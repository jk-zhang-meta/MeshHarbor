// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Pure-Rust Zero-Mihomo Managed Game UDP Accelerator Runtime (`GameAccelRuntime`).
//!
//! Operates completely independently even when daily Mihomo VPN is OFF (`engine_mode =
//! "pure_rust_native"`), or in conflict-free coexistence when Mihomo VPN is ON
//! (`engine_mode = "coexist_with_mihomo"`):
//!
//! - Loopback-only (`127.0.0.1:0`) authenticated SOCKS5-UDP (`UDP ASSOCIATE`, strictly
//!   validating `RSV == 0`, rejecting `FRAG != 0`, bounding concurrent TCP sessions + handshake
//!   deadlines, and binding/revoking per-client UDP associations on TCP close).
//! - Live end-to-end UDP relay loop forwarding authenticated client SOCKS5 UDP datagrams through
//!   Bulk CDN bypass (0 FEC bytes) or MHG1 FEC encoding (`adaptive`, `rs_parity`, `xor_parity`,
//!   `dual_path_race`, `staggered_burst`, `off`) to the selected primary (+ optional warm backup)
//!   upstream relay, draining staggered burst copies on a real timer, decoding/recovering inbound
//!   `MHG1` frames via `ingest_inbound_mhg1`, feeding live loss observations into the adaptive FEC
//!   controller, and re-encapsulating SOCKS5 UDP replies back to the associated client.
//! - Ready for OpenWrt kernel `nftables` TPROXY handoff via `native_game_tproxy_port`.
//! - Decoupled **Game Entry (Primary + Warm Backup)** × **Pinned Game Exit** with explicit live
//!   match-activity TTL pinning and immediate manual override precedence.
//! - Real native `MHGP` UDP Echo probing and RFC 8489/5780 Fresh-Socket STUN NAT discovery
//!   targeting the actual selected path (never silently falling back to loopback or returning
//!   stale cached measurements as fresh success).

use std::collections::HashMap;
#[cfg(feature = "vpn-client")]
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, RwLock as StdRwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use meshharbor_node_core::vpn_policy::GameNatType;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::task::JoinSet;

#[cfg(feature = "vpn-client")]
use meshharbor_vpn_core::game_fec::{GameFecDecoder, GameFecEncoder, GameFecMode};
#[cfg(feature = "vpn-client")]
use meshharbor_vpn_core::game_session::{
    AdaptiveFecController, AdaptiveWindowSample, DecodedGameUdpFrame, GAME_DEFAULT_SAFE_MAX_PAYLOAD,
    GAME_FEAT_BACKUP_ATTACH, GAME_FEAT_DUAL_PATH, GAME_FEAT_FRAGMENT, GAME_FEAT_KEEPALIVE,
    GAME_FEAT_RS_FEC, GAME_FEAT_STAGGERED_BURST, GAME_FEAT_XOR_FEC,
    GAME_OVERLAY_MAX_UDP_WIRE_BYTES, GameAcceptV1, GameAccelEntrySelection, GameAccelExitSelection,
    GameControlMsg, GameEntryMode, GameExitMode, GameFecPolicy, GameRouteCandidate,
    GameRouteSelector, GameTrafficClass, GameUdpFrameBody, GameUdpFragmentReassembler,
    GameUdpProbePacket, MHGP_PROBE_HEADER_LEN, MHGP_PROBE_MAGIC, MHGS_CONTROL_MAGIC, MHGS_VERSION,
    OpenGameV1, RedundancyBudgetGuard, StunFilteringBehavior, StunMappingBehavior, StunNatReport,
    TrafficClassifyInput, UdpEchoProbeReport, classify_game_traffic, compute_game_route_score,
    decode_game_udp_frame, encode_game_udp_fragments, encode_game_udp_inline,
    encode_game_udp_keepalive_into, is_bulk_cdn_host, probe_stun_nat_behavior, probe_udp_echo_rtt,
    set_udp_dscp_ef,
};

const DEFAULT_PROBE_COUNT: u32 = 10;
const MAX_PROBE_COUNT: u32 = 30;
const DEFAULT_PROBE_TIMEOUT_MS: u64 = 400;
const MAX_PROBE_TIMEOUT_MS: u64 = 3000;
const SOCKS5_VERSION: u8 = 0x05;
const SOCKS5_AUTH_USERPASS: u8 = 0x02;
const SOCKS5_CMD_UDP_ASSOCIATE: u8 = 0x03;
const MAX_SOCKS5_SESSIONS: usize = 64;
const SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MATCH_ACTIVITY_TTL_MS: u64 = 30_000;
const MAX_ACTIVE_FLOWS: usize = 512;
const FLOW_IDLE_TTL_MS: u64 = 120_000;
#[cfg(feature = "vpn-client")]
const MAX_DESTINATIONS_PER_SESSION: usize = 64;
#[cfg(feature = "vpn-client")]
const GAME_SESSION_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
#[cfg(feature = "vpn-client")]
const GAME_UPLINK_TAIL_FLUSH_MS: u64 = 10;
#[cfg(feature = "vpn-client")]
const GAME_OPEN_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(500);
#[cfg(feature = "vpn-client")]
const GAME_REQUESTED_FEATURES_ALL: u16 = GAME_FEAT_XOR_FEC
    | GAME_FEAT_RS_FEC
    | GAME_FEAT_DUAL_PATH
    | GAME_FEAT_STAGGERED_BURST
    | GAME_FEAT_KEEPALIVE
    | GAME_FEAT_FRAGMENT;
/// Explicit unknown-telemetry penalty used ONLY for internal route ranking when a node
/// descriptor lacks live jitter/loss probes (`None`), preventing unmeasured nodes from
/// pretending to have synthetic `0.0` jitter/loss (`P1-07`). Never emitted in telemetry.
const UNMEASURED_JITTER_RANK_MS: f64 = 5.0;
const UNMEASURED_LOSS_RANK_PCT: f64 = 0.5;

/// Validated runtime configuration consumed by [`GameAccelRuntime`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameAccelRuntimeConfig {
    pub enabled: bool,
    pub standalone_without_vpn: bool,
    /// `"auto"` or `"manual"`.
    pub entry_mode: String,
    pub primary_entry_id: Option<String>,
    pub backup_entry_id: Option<String>,
    pub dual_path_enabled: bool,
    /// `"auto"`, `"hk"`, `"jp"`, `"sg"`, `"us_west"`, `"eu"`.
    pub exit_region: String,
    pub exit_node_id: Option<String>,
    pub pin_during_match: bool,
    /// `"adaptive"`, `"rs_parity"`, `"xor_parity"`, `"dual_path_race"`, `"staggered_burst"`, `"off"`.
    pub fec_policy: String,
    pub rs_k: u8,
    pub rs_r: u8,
    pub xor_k: u8,
    pub stagger_ms: u16,
    /// Optional OpenWrt kernel `nftables` TPROXY listening port (`0` / `None` = disabled).
    pub native_game_tproxy_port: Option<u16>,
    /// Optional explicit UDP Echo target (`host:port` or `ip:port`) for real `MHGP` probes.
    pub udp_probe_target: Option<String>,
    /// Optional explicit RFC 5780 STUN server (`host:port` or `ip:port`).
    pub stun_server: Option<String>,
}

impl Default for GameAccelRuntimeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            standalone_without_vpn: true,
            entry_mode: "auto".to_string(),
            primary_entry_id: None,
            backup_entry_id: None,
            dual_path_enabled: true,
            exit_region: "auto".to_string(),
            exit_node_id: None,
            pin_during_match: true,
            fec_policy: "adaptive".to_string(),
            rs_k: 4,
            rs_r: 2,
            xor_k: 4,
            stagger_ms: 4,
            native_game_tproxy_port: None,
            udp_probe_target: None,
            stun_server: None,
        }
    }
}

/// Candidate HarborFabric Entry or Exit node exposed to the dual-selector UI & route scorer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GameNodeDescriptor {
    pub id: String,
    pub name: String,
    pub region: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    pub online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_endpoint: Option<String>,
}

/// Complete live telemetry snapshot exposed by [`GameAccelRuntime`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GameAccelLiveTelemetry {
    /// `"pure_rust_native"` (VPN OFF / standalone), `"coexist_with_mihomo"` (VPN ON), or `"stopped"`.
    pub engine_mode: String,
    pub standalone_without_vpn: bool,
    pub vpn_running: bool,
    pub active_primary_entry: Option<String>,
    pub active_backup_entry: Option<String>,
    pub active_exit_node: Option<String>,
    pub match_exit_pinned: bool,
    pub fec_mode_active: String,
    pub fec_recovered_packets: u64,
    pub fec_recovery_rate_pct: f64,
    pub duplicate_dropped: u64,
    pub raw_loss_pct: f64,
    pub effective_loss_pct: f64,
    pub loss_pct: f64,
    pub rtt_ms: Option<f64>,
    pub direct_rtt_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub game_score: Option<f64>,
    pub nat_type: GameNatType,
    pub nat_mapping: String,
    pub nat_filtering: String,
    pub nat_label: String,
    pub bulk_cdn_bypassed_packets: u64,
    pub local_udp_endpoint: Option<String>,
    pub socks5_endpoint: Option<String>,
    pub native_game_tproxy_port: Option<u16>,
    pub dscp_ef_applied: bool,
    pub probed_at_ms: Option<u64>,
}

impl Default for GameAccelLiveTelemetry {
    fn default() -> Self {
        Self {
            engine_mode: "stopped".to_string(),
            standalone_without_vpn: true,
            vpn_running: false,
            active_primary_entry: None,
            active_backup_entry: None,
            active_exit_node: None,
            match_exit_pinned: false,
            fec_mode_active: "off".to_string(),
            fec_recovered_packets: 0,
            fec_recovery_rate_pct: 0.0,
            duplicate_dropped: 0,
            raw_loss_pct: 0.0,
            effective_loss_pct: 0.0,
            loss_pct: 0.0,
            rtt_ms: None,
            direct_rtt_ms: None,
            jitter_ms: None,
            game_score: None,
            nat_type: GameNatType::Unknown,
            nat_mapping: "unknown".to_string(),
            nat_filtering: "unknown".to_string(),
            nat_label: "Unknown".to_string(),
            bulk_cdn_bypassed_packets: 0,
            local_udp_endpoint: None,
            socks5_endpoint: None,
            native_game_tproxy_port: None,
            dscp_ef_applied: false,
            probed_at_ms: None,
        }
    }
}

/// Input parameters for `POST /api/local/vpn/game-boost/probe`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GameProbeRequest {
    #[serde(default)]
    pub udp_target: Option<String>,
    #[serde(default)]
    pub direct_udp_target: Option<String>,
    #[serde(default)]
    pub stun_server: Option<String>,
    #[serde(default)]
    pub probe_count: Option<u32>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Skip public internet STUN fallback when caller only wants explicit endpoints (e.g. unit tests).
    #[serde(default)]
    pub skip_default_stun: bool,
}

/// Structured output of a real native UDP Echo + RFC 5780 STUN probe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameProbeOutcome {
    pub ok: bool,
    pub udp_echo_measured: bool,
    pub stun_measured: bool,
    pub udp_target_used: Option<String>,
    pub stun_server_used: Option<String>,
    pub telemetry: GameAccelLiveTelemetry,
    pub notes: Vec<String>,
}

/// Output of outbound game packet classification & FEC encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundGameDispatch {
    /// Bulk CDN / patch download traffic bypassed BEFORE FEC (zero redundant bytes!).
    BulkCdnBypass(Vec<u8>),
    /// Normal / non-FEC game UDP traffic (0% redundancy overhead).
    DirectPassthrough(Vec<Vec<u8>>),
    /// Encoded `MHG1` frames routed to primary path + optional secondary dual-path / staggered copy.
    FecProtected {
        primary_frames: Vec<Vec<u8>>,
        backup_frames: Vec<Vec<u8>>,
        staggered_queued: usize,
    },
}

/// Parsed destination target inside an RFC 1928 SOCKS5 UDP datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks5UdpTarget {
    Socket(SocketAddr),
    Domain(String, u16),
}

/// Authenticated client credentials for real `MHGS1` `OpenGameV1` handshakes against
/// `GameRelayServer`. Redacts `user_token` in [`std::fmt::Debug`] so bearer tokens never leak.
#[derive(Clone, PartialEq, Eq)]
pub struct GameSessionAuthContext {
    pub user_token: [u8; 32],
    pub credential_revision: u64,
    pub device_id: String,
}

impl std::fmt::Debug for GameSessionAuthContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GameSessionAuthContext")
            .field("user_token", &"[REDACTED]")
            .field("credential_revision", &self.credential_revision)
            .field("device_id", &self.device_id)
            .finish()
    }
}

impl GameSessionAuthContext {
    pub fn is_valid(&self) -> bool {
        !self.user_token.iter().all(|&b| b == 0)
            && !self.device_id.trim().is_empty()
            && self.device_id.len() <= 64
    }
}

/// Ephemeral loopback SOCKS5-UDP adapter credentials for Mihomo coexistence handoff.
#[derive(Clone)]
pub struct LoopbackAdapterInfo {
    pub local_udp_addr: SocketAddr,
    pub socks5_tcp_addr: SocketAddr,
    pub username: String,
    pub password: String,
    pub dscp_ef_applied: bool,
}

impl std::fmt::Debug for LoopbackAdapterInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoopbackAdapterInfo")
            .field("local_udp_addr", &self.local_udp_addr)
            .field("socks5_tcp_addr", &self.socks5_tcp_addr)
            .field("username", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("dscp_ef_applied", &self.dscp_ef_applied)
            .finish()
    }
}

#[derive(Debug, Clone)]
struct Socks5UdpAssociation {
    #[allow(dead_code)]
    client_ip: IpAddr,
    /// `0` allows any loopback source port from `client_ip`; non-zero restricts to that exact port.
    #[allow(dead_code)]
    allowed_client_port: u16,
}

/// Flow/mapping ownership key:
/// - `RelaySession`: RFC 4787 destination-independent mapping identity
///   `(assoc_id, client_udp, addr_family_v6, exit_node_id)` so multiple game destinations from
///   the same local UDP socket share ONE `MHGS1` session & Exit public `IP:port`!
/// - `DirectBypass`: Bulk CDN direct UDP bypass (0 FEC bytes, no game relay session).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum FlowKey {
    RelaySession {
        assoc_id: u64,
        client_udp: SocketAddr,
        addr_family_v6: bool,
        exit_node_id: String,
    },
    DirectBypass {
        assoc_id: u64,
        client_udp: SocketAddr,
        original_dst: SocketAddr,
    },
}

impl FlowKey {
    fn assoc_id(&self) -> u64 {
        match self {
            Self::RelaySession { assoc_id, .. } | Self::DirectBypass { assoc_id, .. } => *assoc_id,
        }
    }

    fn client_udp(&self) -> SocketAddr {
        match self {
            Self::RelaySession { client_udp, .. } | Self::DirectBypass { client_udp, .. } => {
                *client_udp
            }
        }
    }

    fn is_relay_session(&self) -> bool {
        matches!(self, Self::RelaySession { .. })
    }
}

#[cfg(feature = "vpn-client")]
struct FlowFecState {
    encoder: GameFecEncoder,
    decoder: GameFecDecoder,
    policy_epoch: u64,
    wire_mode: GameFecMode,
    pending_group_since_ms: Option<u64>,
    last_used_tick: u64,
    prev_wire_received: u64,
    prev_fec_recovered: u64,
    prev_duplicate_dropped: u64,
}

#[cfg(feature = "vpn-client")]
impl FlowFecState {
    fn new(wire_mode: GameFecMode, policy_epoch: u64, tick: u64) -> Self {
        let encoder = GameFecEncoder::new(wire_mode)
            .unwrap_or_else(|_| GameFecEncoder::new(GameFecMode::Off).expect("Off FEC valid"));
        Self {
            encoder,
            decoder: GameFecDecoder::with_limits(256 * 1024, 250),
            policy_epoch,
            wire_mode,
            pending_group_since_ms: None,
            last_used_tick: tick,
            prev_wire_received: 0,
            prev_fec_recovered: 0,
            prev_duplicate_dropped: 0,
        }
    }
}

#[cfg(feature = "vpn-client")]
struct PerDestinationFecTable {
    tick: u64,
    entries: HashMap<SocketAddr, FlowFecState>,
}

#[cfg(feature = "vpn-client")]
impl PerDestinationFecTable {
    fn new() -> Self {
        Self {
            tick: 0,
            entries: HashMap::new(),
        }
    }

    fn get_or_insert_mut(
        &mut self,
        dst: SocketAddr,
        wire_mode: GameFecMode,
        policy_epoch: u64,
    ) -> &mut FlowFecState {
        self.tick = self.tick.wrapping_add(1);
        let cur_tick = self.tick;
        if !self.entries.contains_key(&dst) && self.entries.len() >= MAX_DESTINATIONS_PER_SESSION {
            if let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(_, st)| st.last_used_tick)
                .map(|(a, _)| *a)
            {
                self.entries.remove(&victim);
            }
        }
        let entry = self
            .entries
            .entry(dst)
            .or_insert_with(|| FlowFecState::new(wire_mode, policy_epoch, cur_tick));
        entry.last_used_tick = cur_tick;
        entry
    }
}

/// Return `true` iff `ip` is in MeshHarbor's encrypted WireGuard/QUIC overlay address space
/// (`100.64.0.0/10` IPv4 CGNAT or `fd72:6f6f:6d6c::/48` derived IPv6 — excluding loopback).
fn is_overlay_only_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (64..=127).contains(&o[1])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0xfd72 && s[1] == 0x6f6f && s[2] == 0x6d6c
        }
    }
}

/// Per-org userspace overlay netstack hook used on OS-free overlay hosts (e.g. Windows
/// `netstack` mode where `100.64.0.0/10` has no Windows OS route table entry).
#[cfg(feature = "overlay-netstack")]
#[derive(Clone)]
struct OverlayNetstackUdpConfig {
    org_key: String,
    explicit_netstack: bool,
    handle_rx: tokio::sync::watch::Receiver<Option<tunnel_core::overlay::netstack::NetstackHandle>>,
}

#[cfg(feature = "overlay-netstack")]
impl OverlayNetstackUdpConfig {
    fn should_use_netstack(&self) -> bool {
        self.explicit_netstack
            || !crate::overlay_supervision::process_can_create_os_tun()
            || crate::overlay_supervision::is_org_in_netstack_mode(&self.org_key)
            || self.handle_rx.borrow().is_some()
    }

    fn current_handle(&self) -> Option<tunnel_core::overlay::netstack::NetstackHandle> {
        self.handle_rx.borrow().clone()
    }
}

/// Upstream UDP send half supporting both OS kernel sockets (Linux/macOS TUN, loopback tests,
/// public Bulk CDN bypass) and in-process userspace netstack sockets (`NetstackHandle::udp_bind`).
#[derive(Clone)]
enum UpstreamUdpSender {
    Os(Arc<UdpSocket>),
    #[cfg(feature = "overlay-netstack")]
    Netstack(tunnel_core::overlay::netstack::NsUdpSender),
}

impl UpstreamUdpSender {
    async fn send_to(&self, data: &[u8], dst: SocketAddr) -> std::io::Result<()> {
        match self {
            Self::Os(sock) => sock.send_to(data, dst).await.map(|_| ()),
            #[cfg(feature = "overlay-netstack")]
            Self::Netstack(ns) => ns.send_to(data, dst).await,
        }
    }

    #[cfg(feature = "vpn-client")]
    async fn send_mhgs1_wire(
        &self,
        wire: &[u8],
        dst: SocketAddr,
        allow_fragment: bool,
        frag_seq: &AtomicU64,
    ) -> std::io::Result<()> {
        if allow_fragment
            && let Some(frags) = encode_game_udp_fragments(
                wire,
                GAME_OVERLAY_MAX_UDP_WIRE_BYTES,
                frag_seq.fetch_add(1, Ordering::Relaxed) as u16,
            )
        {
            for frag in frags {
                self.send_to(&frag, dst).await?;
            }
            return Ok(());
        }
        self.send_to(wire, dst).await
    }

    fn try_send_close(&self, data: Vec<u8>, dst: SocketAddr) {
        match self {
            Self::Os(sock) => {
                let _ = sock.try_send_to(&data, dst);
            }
            #[cfg(feature = "overlay-netstack")]
            Self::Netstack(ns) => {
                let ns = ns.clone();
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    rt.spawn(async move {
                        let _ = ns.send_to(&data, dst).await;
                    });
                }
            }
        }
    }

    fn matches_family(&self, want_ipv6: bool) -> bool {
        match self {
            Self::Os(sock) => sock
                .local_addr()
                .is_ok_and(|a| a.is_ipv6() == want_ipv6),
            #[cfg(feature = "overlay-netstack")]
            Self::Netstack(_) => true,
        }
    }

    fn supports_target(&self, target: SocketAddr, prefer_netstack: bool) -> bool {
        match self {
            Self::Os(sock) => {
                !prefer_netstack
                    && sock
                        .local_addr()
                        .is_ok_and(|a| a.is_ipv6() == target.is_ipv6())
            }
            #[cfg(feature = "overlay-netstack")]
            Self::Netstack(_) => prefer_netstack && is_overlay_only_ip(target.ip()),
        }
    }

    #[cfg(test)]
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match self {
            Self::Os(sock) => sock.local_addr(),
            #[cfg(feature = "overlay-netstack")]
            Self::Netstack(_) => Err(std::io::Error::other("userspace netstack udp socket")),
        }
    }
}

enum UpstreamUdpReceiver {
    Os(Arc<UdpSocket>),
    #[cfg(feature = "overlay-netstack")]
    Netstack(tunnel_core::overlay::netstack::NsUdpSocket),
}

impl UpstreamUdpReceiver {
    async fn recv_from(&mut self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        match self {
            Self::Os(sock) => sock.recv_from(buf).await,
            #[cfg(feature = "overlay-netstack")]
            Self::Netstack(ns) => {
                let (data, src) = ns.recv_from().await?;
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok((n, src))
            }
        }
    }
}

struct FlowShared {
    key: FlowKey,
    mapping_id: u64,
    upstream_sock: UpstreamUdpSender,
    /// Optional companion upstream UDP socket for backup path / mixed IPv4-IPv6 dual-path (`P0-01`).
    backup_upstream_sock: StdMutex<Option<UpstreamUdpSender>>,
    last_used_ms: AtomicU64,
    expected_peers: StdMutex<Vec<SocketAddr>>,
    /// Active authenticated `MHGS1` session ID (`0` until `GameAcceptV1` commits).
    session_id: AtomicU64,
    /// Negotiated maximum raw UDP payload size from `GameAcceptV1`.
    negotiated_max_payload: AtomicU64,
    /// Negotiated capability bitmask (`GAME_FEAT_*`) from `GameAcceptV1`.
    accepted_features: AtomicU64,
    /// Active relay endpoint that currently owns this `MHGS1` session.
    active_relay_addr: StdRwLock<Option<SocketAddr>>,
    /// Backup relay endpoint already registered via `RegisterBackupPeer`.
    registered_backup_addr: StdRwLock<Option<SocketAddr>>,
    /// Serializes `OpenGameV1` / Entry-migration handshakes per mapping (`GameAcceptV1` has no req ID).
    handshake_lock: AsyncMutex<()>,
    #[cfg(feature = "vpn-client")]
    pending_accept: StdMutex<Option<(SocketAddr, tokio::sync::oneshot::Sender<GameAcceptV1>)>>,
    #[cfg(feature = "vpn-client")]
    per_dst_fec: StdMutex<PerDestinationFecTable>,
}

impl FlowShared {
    fn touch(&self, now_ms: u64) {
        self.last_used_ms.store(now_ms, Ordering::Relaxed);
    }

    fn socket_for_family(&self, want_ipv6: bool) -> Option<UpstreamUdpSender> {
        if self.upstream_sock.matches_family(want_ipv6) {
            return Some(self.upstream_sock.clone());
        }
        self.backup_upstream_sock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|s| s.matches_family(want_ipv6))
            .cloned()
    }

    fn socket_for_target(
        &self,
        target: SocketAddr,
        prefer_netstack: bool,
    ) -> Option<UpstreamUdpSender> {
        if self.upstream_sock.supports_target(target, prefer_netstack) {
            return Some(self.upstream_sock.clone());
        }
        self.backup_upstream_sock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|s| s.supports_target(target, prefer_netstack))
            .cloned()
    }

    fn record_expected_peer(&self, peer: SocketAddr) {
        let mut peers = self.expected_peers.lock().unwrap_or_else(|e| e.into_inner());
        if !peers.contains(&peer) {
            if peers.len() >= 8 {
                peers.remove(0);
            }
            peers.push(peer);
        }
    }

    fn accepts_peer(&self, peer: SocketAddr) -> bool {
        self.expected_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&peer)
    }

    /// Best-effort non-blocking `MHGS1` `CloseSession` notification when tearing down a session.
    fn send_close_best_effort(&self) {
        #[cfg(feature = "vpn-client")]
        {
            let sid = self.session_id.swap(0, Ordering::AcqRel);
            if sid != 0
                && let Some(relay_addr) =
                    *self.active_relay_addr.read().unwrap_or_else(|e| e.into_inner())
                && let Ok(wire) = (GameControlMsg::CloseSession {
                    session_id: sid,
                    reason: 0,
                })
                .encode()
            {
                if let Some(sock) = self.socket_for_family(relay_addr.is_ipv6()) {
                    sock.try_send_close(wire, relay_addr);
                }
            }
        }
    }
}

struct FlowEntry {
    shared: Arc<FlowShared>,
    reader_aborts: StdMutex<Vec<tokio::task::AbortHandle>>,
}

impl FlowEntry {
    fn new(shared: Arc<FlowShared>, primary_abort: tokio::task::AbortHandle) -> Self {
        Self {
            shared,
            reader_aborts: StdMutex::new(vec![primary_abort]),
        }
    }

    fn push_reader_abort(&self, abort: tokio::task::AbortHandle) {
        self.reader_aborts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(abort);
    }

    fn abort_all(&self) {
        self.shared.send_close_best_effort();
        let handles = std::mem::take(
            &mut *self
                .reader_aborts
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        for h in handles {
            h.abort();
        }
    }
}

#[cfg(feature = "vpn-client")]
struct QueuedStaggeredPacket {
    assoc_id: Option<u64>,
    due_at_ms: u64,
    expires_at_ms: u64,
    target: SocketAddr,
    upstream_sock: Option<UpstreamUdpSender>,
    data: Vec<u8>,
}

/// Bounded association-aware staggered burst queue allowing immediate revocation of pending
/// staggered transmissions on SOCKS5 TCP EOF (`P1-02`).
#[cfg(feature = "vpn-client")]
struct AssocStaggeredQueue {
    max_entries: usize,
    max_copy_age_ms: u64,
    queue: VecDeque<QueuedStaggeredPacket>,
}

#[cfg(feature = "vpn-client")]
impl AssocStaggeredQueue {
    fn new(max_entries: usize, max_copy_age_ms: u64) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_copy_age_ms: max_copy_age_ms.max(1),
            queue: VecDeque::with_capacity(max_entries.min(256)),
        }
    }

    fn enqueue(
        &mut self,
        now_ms: u64,
        stagger_ms: u16,
        assoc_id: Option<u64>,
        target: SocketAddr,
        upstream_sock: Option<UpstreamUdpSender>,
        data: Vec<u8>,
    ) -> bool {
        while self
            .queue
            .front()
            .is_some_and(|front| now_ms > front.expires_at_ms)
        {
            self.queue.pop_front();
        }
        if self.queue.len() >= self.max_entries {
            return false;
        }
        let due_at_ms = now_ms.saturating_add(stagger_ms as u64);
        let expires_at_ms = due_at_ms.saturating_add(self.max_copy_age_ms);
        self.queue.push_back(QueuedStaggeredPacket {
            assoc_id,
            due_at_ms,
            expires_at_ms,
            target,
            upstream_sock,
            data,
        });
        true
    }

    fn purge_association(&mut self, assoc_id: u64) -> usize {
        let before = self.queue.len();
        self.queue.retain(|item| item.assoc_id != Some(assoc_id));
        before.saturating_sub(self.queue.len())
    }

    fn clear(&mut self) {
        self.queue.clear();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.queue.len()
    }

    fn next_due_ms(&self) -> Option<u64> {
        self.queue.iter().map(|e| e.due_at_ms).min()
    }

    fn drain_due(&mut self, now_ms: u64) -> Vec<QueuedStaggeredPacket> {
        let mut due = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.queue.len());
        while let Some(item) = self.queue.pop_front() {
            if now_ms > item.expires_at_ms {
                continue;
            } else if now_ms >= item.due_at_ms {
                due.push(item);
            } else {
                remaining.push_back(item);
            }
        }
        self.queue = remaining;
        due
    }
}

#[cfg(feature = "vpn-client")]
impl Default for AssocStaggeredQueue {
    fn default() -> Self {
        Self::new(256, 150)
    }
}

struct AssociationGuard {
    assoc_id: u64,
    core: Arc<GameAccelCore>,
}

impl Drop for AssociationGuard {
    fn drop(&mut self) {
        self.core.remove_association(self.assoc_id);
    }
}

struct RunningAdapter {
    info: LoopbackAdapterInfo,
    stop_flag: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl RunningAdapter {
    async fn stop(self) {
        self.stop_flag.store(true, Ordering::Release);
        self.stop_notify.notify_waiters();
        for mut t in self.tasks {
            // Give cooperative shutdown (including JoinSet session abort/drain) a bounded window.
            if tokio::time::timeout(Duration::from_millis(500), &mut t)
                .await
                .is_err()
            {
                t.abort();
                let _ = t.await;
            }
        }
    }
}

/// Lock-free atomic hot-path counters updated per packet without touching async mutexes.
#[derive(Default)]
struct AtomicCounters {
    raw_sent: AtomicU64,
    wire_received: AtomicU64,
    fec_recovered: AtomicU64,
    duplicate_dropped: AtomicU64,
    bulk_cdn_bypassed: AtomicU64,
    staggered_sent: AtomicU64,
    /// Fixed-point basis points (`0..=10_000` => `0.00%..=100.00%`).
    raw_loss_bps: AtomicU64,
    effective_loss_bps: AtomicU64,
    /// Per-1s live adaptive window deltas.
    window_outbound_pkts: AtomicU64,
    #[cfg(feature = "vpn-client")]
    window_inbound_pkts: AtomicU64,
    #[cfg(feature = "vpn-client")]
    prev_window_fec_recovered: AtomicU64,
}

#[derive(Debug, Clone, Default)]
struct CachedProbeMeasurements {
    rtt_ms: Option<f64>,
    baseline_rtt_ms: Option<f64>,
    direct_rtt_ms: Option<f64>,
    jitter_ms: Option<f64>,
    raw_loss_pct: Option<f64>,
    game_score: Option<f64>,
    nat_type: GameNatType,
    nat_mapping: Option<String>,
    nat_filtering: Option<String>,
    nat_label: Option<String>,
    probed_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Default)]
struct ActiveRouteSnapshot {
    engine_mode: String,
    standalone_without_vpn: bool,
    vpn_running: bool,
    active_primary_entry: Option<String>,
    active_backup_entry: Option<String>,
    active_exit_node: Option<String>,
    active_primary_udp: Option<SocketAddr>,
    active_backup_udp: Option<SocketAddr>,
    active_exit_udp: Option<SocketAddr>,
    match_exit_pinned: bool,
    fec_mode_active: String,
    native_game_tproxy_port: Option<u16>,
    local_udp_endpoint: Option<String>,
    socks5_endpoint: Option<String>,
    dscp_ef_applied: bool,
}

impl ActiveRouteSnapshot {
    /// True ONLY when BOTH primary and backup relay UDP endpoints are resolved and distinct
    /// (`P0-01`: never derive dual-path availability from a backup ID alone!).
    #[cfg(feature = "vpn-client")]
    fn has_distinct_dual_path(&self) -> bool {
        self.active_backup_entry.is_some()
            && self.active_primary_udp.is_some()
            && self.active_backup_udp.is_some()
            && self.active_backup_udp != self.active_primary_udp
    }

    /// Clear all live endpoints and retained active route IDs when stopped/disabled (`P1-07`).
    fn clear_stopped(&mut self) {
        self.engine_mode = "stopped".to_string();
        self.active_primary_entry = None;
        self.active_backup_entry = None;
        self.active_exit_node = None;
        self.active_primary_udp = None;
        self.active_backup_udp = None;
        self.active_exit_udp = None;
        self.local_udp_endpoint = None;
        self.socks5_endpoint = None;
        self.dscp_ef_applied = false;
        self.fec_mode_active = "off".to_string();
        self.match_exit_pinned = false;
    }
}

#[cfg(feature = "vpn-client")]
struct DataPlaneState {
    configured_policy: GameFecPolicy,
    effective_policy: GameFecPolicy,
    effective_wire_mode: GameFecMode,
    policy_epoch: u64,
    encoder: GameFecEncoder,
    decoder: GameFecDecoder,
    adaptive: AdaptiveFecController,
    stagger_queue: AssocStaggeredQueue,
    budget_guard: RedundancyBudgetGuard,
    budget_throttled: bool,
    route_selector: GameRouteSelector,
    dual_path_available: bool,
}

#[cfg(feature = "vpn-client")]
impl DataPlaneState {
    fn new() -> Self {
        let features =
            GAME_FEAT_XOR_FEC | GAME_FEAT_RS_FEC | GAME_FEAT_DUAL_PATH | GAME_FEAT_STAGGERED_BURST;
        Self {
            configured_policy: GameFecPolicy::Adaptive,
            effective_policy: GameFecPolicy::Off,
            effective_wire_mode: GameFecMode::Off,
            policy_epoch: 0,
            encoder: GameFecEncoder::new(GameFecMode::Off).expect("Off FEC mode is always valid"),
            decoder: GameFecDecoder::with_limits(256 * 1024, 250),
            adaptive: AdaptiveFecController::with_capabilities(features),
            stagger_queue: AssocStaggeredQueue::default(),
            budget_guard: RedundancyBudgetGuard::default(),
            budget_throttled: false,
            route_selector: GameRouteSelector::new(),
            dual_path_available: false,
        }
    }

    fn apply_policy(&mut self, policy: GameFecPolicy, has_backup_path: bool) -> Result<String> {
        policy.validate()?;
        self.configured_policy = policy;
        self.dual_path_available = has_backup_path;
        let accepted =
            GAME_FEAT_XOR_FEC | GAME_FEAT_RS_FEC | GAME_FEAT_DUAL_PATH | GAME_FEAT_STAGGERED_BURST;
        let (eff_policy, wire_mode) =
            policy.resolve_effective_downlink(&self.adaptive, has_backup_path, accepted)?;
        self.effective_policy = eff_policy;
        if self.effective_wire_mode != wire_mode {
            self.effective_wire_mode = wire_mode;
            self.policy_epoch = self.policy_epoch.wrapping_add(1);
        }
        let _ = self.encoder.set_mode_flushing(wire_mode)?;
        Ok(format_fec_active_label(policy, eff_policy, wire_mode))
    }
}

#[cfg(feature = "vpn-client")]
fn format_fec_active_label(
    configured: GameFecPolicy,
    effective: GameFecPolicy,
    wire_mode: GameFecMode,
) -> String {
    let eff_str = match (effective, wire_mode) {
        (GameFecPolicy::DualPathRace, _) => "dual_path_race".to_string(),
        (GameFecPolicy::StaggeredBurst { stagger_ms }, _) => {
            format!("staggered_burst({stagger_ms}ms)")
        }
        (_, GameFecMode::RsParity { k, r }) => format!("rs_parity({k},{r})"),
        (_, GameFecMode::XorParity { group_size }) => format!("xor_parity({group_size})"),
        (_, GameFecMode::DualDuplicate) => "dual_duplicate".to_string(),
        (_, GameFecMode::Off) => "off".to_string(),
    };
    if configured == GameFecPolicy::Adaptive {
        format!("adaptive({eff_str})")
    } else {
        eff_str
    }
}

#[cfg(feature = "vpn-client")]
fn config_to_fec_policy(cfg: &GameAccelRuntimeConfig) -> Result<GameFecPolicy> {
    let p = match cfg.fec_policy.trim().to_ascii_lowercase().as_str() {
        "" | "adaptive" | "auto" => GameFecPolicy::Adaptive,
        "off" => GameFecPolicy::Off,
        "xor_parity" => GameFecPolicy::XorParity(cfg.xor_k),
        "rs_parity" => GameFecPolicy::RsParity {
            k: cfg.rs_k,
            r: cfg.rs_r,
        },
        "dual_path_race" | "dual_duplicate" => GameFecPolicy::DualPathRace,
        "staggered_burst" => GameFecPolicy::StaggeredBurst {
            stagger_ms: cfg.stagger_ms,
        },
        other => bail!("unsupported fec_policy `{other}`"),
    };
    p.validate()?;
    Ok(p)
}

#[cfg(not(feature = "vpn-client"))]
fn format_fallback_fec_label(cfg: &GameAccelRuntimeConfig) -> String {
    match cfg.fec_policy.trim().to_ascii_lowercase().as_str() {
        "" | "adaptive" | "auto" => "adaptive(off)".to_string(),
        "rs_parity" => format!("rs_parity({},{})", cfg.rs_k, cfg.rs_r),
        "xor_parity" => format!("xor_parity({})", cfg.xor_k),
        "dual_path_race" | "dual_duplicate" => "dual_path_race".to_string(),
        "staggered_burst" => format!("staggered_burst({}ms)", cfg.stagger_ms),
        _ => "off".to_string(),
    }
}

/// Process-wide registry mapping canonical `vpn_data_dir` -> managed [`GameAccelRuntime`].
static RUNTIME_REGISTRY: OnceLock<StdMutex<HashMap<PathBuf, Arc<GameAccelRuntime>>>> =
    OnceLock::new();

fn registry_key(vpn_data_dir: &Path) -> PathBuf {
    std::fs::canonicalize(vpn_data_dir).unwrap_or_else(|_| vpn_data_dir.to_path_buf())
}

/// Shared inner dataplane + association state accessed cleanly by both [`GameAccelRuntime`]
/// methods and the live loopback SOCKS5-UDP relay tasks.
struct GameAccelCore {
    config: StdRwLock<GameAccelRuntimeConfig>,
    auth_ctx: StdRwLock<Option<GameSessionAuthContext>>,
    #[cfg(feature = "overlay-netstack")]
    overlay_netstack: StdRwLock<Option<OverlayNetstackUdpConfig>>,
    route: StdRwLock<ActiveRouteSnapshot>,
    probe_cache: StdRwLock<CachedProbeMeasurements>,
    counters: AtomicCounters,
    /// Explicit live-match expiration timestamp (Unix ms). `0` means no match is active.
    match_active_until_ms: AtomicU64,
    next_assoc_id: AtomicU64,
    next_mapping_id: AtomicU64,
    next_frag_id: AtomicU64,
    active_sessions: AtomicUsize,
    associations: StdRwLock<HashMap<u64, Socks5UdpAssociation>>,
    /// Per-mapping `MHGS1` relay sessions & Bulk-CDN direct bypass flows.
    flows: StdRwLock<HashMap<FlowKey, Arc<FlowEntry>>>,
    stagger_notify: Arc<Notify>,
    #[cfg(feature = "vpn-client")]
    dataplane: StdMutex<DataPlaneState>,
}

impl GameAccelCore {
    fn new() -> Self {
        Self {
            config: StdRwLock::new(GameAccelRuntimeConfig::default()),
            auth_ctx: StdRwLock::new(None),
            #[cfg(feature = "overlay-netstack")]
            overlay_netstack: StdRwLock::new(None),
            route: StdRwLock::new(ActiveRouteSnapshot {
                engine_mode: "stopped".to_string(),
                standalone_without_vpn: true,
                fec_mode_active: "off".to_string(),
                ..Default::default()
            }),
            probe_cache: StdRwLock::new(CachedProbeMeasurements::default()),
            counters: AtomicCounters::default(),
            match_active_until_ms: AtomicU64::new(0),
            next_assoc_id: AtomicU64::new(1),
            next_mapping_id: AtomicU64::new(1),
            next_frag_id: AtomicU64::new(1),
            active_sessions: AtomicUsize::new(0),
            associations: StdRwLock::new(HashMap::new()),
            flows: StdRwLock::new(HashMap::new()),
            stagger_notify: Arc::new(Notify::new()),
            #[cfg(feature = "vpn-client")]
            dataplane: StdMutex::new(DataPlaneState::new()),
        }
    }

    #[cfg(feature = "overlay-netstack")]
    fn set_overlay_netstack(
        &self,
        org_key: String,
        explicit_netstack: bool,
        handle_rx: tokio::sync::watch::Receiver<Option<tunnel_core::overlay::netstack::NetstackHandle>>,
    ) {
        *self
            .overlay_netstack
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(OverlayNetstackUdpConfig {
            org_key,
            explicit_netstack,
            handle_rx,
        });
    }

    fn should_use_netstack_for_target(&self, target: SocketAddr) -> bool {
        #[cfg(feature = "overlay-netstack")]
        {
            is_overlay_only_ip(target.ip())
                && self
                    .overlay_netstack
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .is_some_and(OverlayNetstackUdpConfig::should_use_netstack)
        }
        #[cfg(not(feature = "overlay-netstack"))]
        {
            let _ = target;
            false
        }
    }

    #[cfg(feature = "overlay-netstack")]
    fn active_netstack_handle(&self) -> Option<tunnel_core::overlay::netstack::NetstackHandle> {
        self.overlay_netstack
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(OverlayNetstackUdpConfig::current_handle)
    }

    fn evict_flow_if_same(&self, flow: &Arc<FlowShared>) {
        let removed = {
            let mut flows = self.flows.write().unwrap_or_else(|e| e.into_inner());
            let should_remove = flows
                .get(&flow.key)
                .is_some_and(|entry| Arc::ptr_eq(&entry.shared, flow));
            if should_remove {
                flows.remove(&flow.key)
            } else {
                None
            }
        };
        if let Some(entry) = removed {
            entry.abort_all();
        }
    }

    fn set_auth_context(&self, next: Option<GameSessionAuthContext>) {
        let changed = {
            let mut slot = self.auth_ctx.write().unwrap_or_else(|e| e.into_inner());
            if *slot != next {
                *slot = next;
                true
            } else {
                false
            }
        };
        if changed {
            // Credential rotation or revocation tears down existing MHGS1 relay sessions immediately
            // so future datagrams authenticate cleanly with the fresh credential revision!
            let evicted: Vec<Arc<FlowEntry>> = {
                let mut flows = self.flows.write().unwrap_or_else(|e| e.into_inner());
                let keys: Vec<FlowKey> = flows
                    .keys()
                    .filter(|k| k.is_relay_session())
                    .cloned()
                    .collect();
                keys.into_iter().filter_map(|k| flows.remove(&k)).collect()
            };
            for f in evicted {
                f.abort_all();
            }
        }
    }

    fn mark_match_activity(&self, now_ms: u64) {
        let until = now_ms.saturating_add(MATCH_ACTIVITY_TTL_MS);
        self.match_active_until_ms.store(until, Ordering::Release);
        let pin_enabled = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .pin_during_match;
        if pin_enabled {
            let mut rt = self.route.write().unwrap_or_else(|e| e.into_inner());
            if rt.active_exit_node.is_some() {
                rt.match_exit_pinned = true;
            }
        }
    }

    fn end_match(&self) {
        self.match_active_until_ms.store(0, Ordering::Release);
        let mut rt = self.route.write().unwrap_or_else(|e| e.into_inner());
        rt.match_exit_pinned = false;
    }

    fn is_match_active(&self, now_ms: u64) -> bool {
        self.match_active_until_ms.load(Ordering::Acquire) > now_ms
    }

    fn register_association(
        self: &Arc<Self>,
        client_ip: IpAddr,
        allowed_client_port: u16,
    ) -> AssociationGuard {
        let assoc_id = self.next_assoc_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut map = self.associations.write().unwrap_or_else(|e| e.into_inner());
            map.insert(
                assoc_id,
                Socks5UdpAssociation {
                    client_ip,
                    allowed_client_port,
                },
            );
        }
        AssociationGuard {
            assoc_id,
            core: Arc::clone(self),
        }
    }

    fn remove_association(&self, assoc_id: u64) {
        // Strict lock order (`P1-02`): `associations -> flows` AND `associations -> dataplane`
        // held atomically so an in-flight outbound task awaiting DNS or socket bind can NEVER
        // register a flow or enqueue a staggered copy after `remove_association` runs.
        let mut assocs = self.associations.write().unwrap_or_else(|e| e.into_inner());
        assocs.remove(&assoc_id);

        let out = {
            let mut flows = self.flows.write().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<FlowKey> = flows
                .keys()
                .filter(|k| k.assoc_id() == assoc_id)
                .cloned()
                .collect();
            let mut out = Vec::with_capacity(keys.len());
            for k in keys {
                if let Some(entry) = flows.remove(&k) {
                    out.push(entry);
                }
            }
            out
        };

        #[cfg(feature = "vpn-client")]
        {
            let mut dp = self.dataplane.lock().unwrap_or_else(|e| e.into_inner());
            let _ = dp.stagger_queue.purge_association(assoc_id);
        }

        // P1-02: Cancel all flow reader tasks atomically WHILE still holding
        // `associations.write()` so removal, flow cleanup, queue purging, and
        // reader cancellation form one indivisible critical section.
        for flow in out {
            flow.abort_all();
        }
    }

    fn clear_all_associations(&self) {
        let mut assocs = self.associations.write().unwrap_or_else(|e| e.into_inner());
        assocs.clear();
        let drained: Vec<Arc<FlowEntry>> = {
            let mut flows = self.flows.write().unwrap_or_else(|e| e.into_inner());
            flows.drain().map(|(_, v)| v).collect()
        };
        #[cfg(feature = "vpn-client")]
        {
            self.dataplane
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .stagger_queue
                .clear();
        }
        for flow in drained {
            flow.abort_all();
        }
    }

    fn evict_idle_flows(&self, now_ms: u64) {
        let evicted: Vec<Arc<FlowEntry>> = {
            let mut flows = self.flows.write().unwrap_or_else(|e| e.into_inner());
            let stale: Vec<FlowKey> = flows
                .iter()
                .filter_map(|(k, entry)| {
                    let last = entry.shared.last_used_ms.load(Ordering::Relaxed);
                    (now_ms.saturating_sub(last) >= FLOW_IDLE_TTL_MS).then(|| k.clone())
                })
                .collect();
            let mut out = Vec::with_capacity(stale.len());
            for k in stale {
                if let Some(e) = flows.remove(&k) {
                    out.push(e);
                }
            }
            out
        };
        for flow in evicted {
            flow.abort_all();
        }
    }

    fn lookup_flow(&self, key: &FlowKey, now_ms: u64) -> Option<Arc<FlowShared>> {
        let flows = self.flows.read().unwrap_or_else(|e| e.into_inner());
        let found = flows.get(key)?;
        found.shared.touch(now_ms);
        Some(Arc::clone(&found.shared))
    }

    /// Atomically insert a per-flow entry ONLY while `entry.shared.key.assoc_id()` is still live
    /// under strict lock order `associations -> flows` (`P1-02`). Aborts the candidate entry's
    /// reader task(s) and returns `None` if the association was already removed.
    fn insert_flow_if_associated(&self, entry: Arc<FlowEntry>) -> Option<Arc<FlowShared>> {
        let key = entry.shared.key.clone();
        let aid = key.assoc_id();
        let shared = Arc::clone(&entry.shared);
        let (inserted, replaced, evicted) = {
            let assocs = self.associations.read().unwrap_or_else(|e| e.into_inner());
            if !assocs.contains_key(&aid) {
                (false, None, None)
            } else {
                let mut flows = self.flows.write().unwrap_or_else(|e| e.into_inner());
                let mut evicted = None;
                if flows.len() >= MAX_ACTIVE_FLOWS && !flows.contains_key(&key) {
                    if let Some(oldest_key) = flows
                        .iter()
                        .min_by_key(|(_, f)| f.shared.last_used_ms.load(Ordering::Relaxed))
                        .map(|(k, _)| k.clone())
                    {
                        evicted = flows.remove(&oldest_key);
                    }
                }
                let replaced = flows.insert(key, Arc::clone(&entry));
                (true, replaced, evicted)
            }
        };
        if !inserted {
            entry.abort_all();
            return None;
        }
        if let Some(old) = replaced {
            old.abort_all();
        }
        if let Some(ev) = evicted {
            ev.abort_all();
        }
        Some(shared)
    }

    /// Atomically attach a companion backup/mixed-family upstream UDP socket & reader task to an
    /// active flow under strict lock order `associations -> flows` (`P0-01`, `P1-02`).
    fn attach_companion_socket_if_associated(
        &self,
        flow: &Arc<FlowShared>,
        comp_sock: UpstreamUdpSender,
        comp_abort: tokio::task::AbortHandle,
    ) -> Option<UpstreamUdpSender> {
        let key = &flow.key;
        let aid = key.assoc_id();
        let rejected_abort = {
            let assocs = self.associations.read().unwrap_or_else(|e| e.into_inner());
            if !assocs.contains_key(&aid) {
                Some(comp_abort)
            } else {
                let flows = self.flows.read().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = flows.get(key)
                    && Arc::ptr_eq(&entry.shared, flow)
                {
                    *flow
                        .backup_upstream_sock
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Some(comp_sock.clone());
                    entry.push_reader_abort(comp_abort);
                    None
                } else {
                    Some(comp_abort)
                }
            }
        };
        if let Some(abort) = rejected_abort {
            abort.abort();
            None
        } else {
            Some(comp_sock)
        }
    }

    #[cfg(feature = "vpn-client")]
    fn enqueue_staggered_if_associated(
        &self,
        now_ms: u64,
        stagger_ms: u16,
        assoc_id: Option<u64>,
        target: SocketAddr,
        upstream_sock: Option<UpstreamUdpSender>,
        data: Vec<u8>,
    ) -> bool {
        let ok = if let Some(aid) = assoc_id {
            // Strict lock order (`P1-02`): `associations -> dataplane` ensures no staggered
            // copy can be enqueued after `remove_association(aid)` removes the association.
            let assocs = self.associations.read().unwrap_or_else(|e| e.into_inner());
            if !assocs.contains_key(&aid) {
                false
            } else {
                let mut dp = self.dataplane.lock().unwrap_or_else(|e| e.into_inner());
                dp.stagger_queue
                    .enqueue(now_ms, stagger_ms, Some(aid), target, upstream_sock, data)
            }
        } else {
            let mut dp = self.dataplane.lock().unwrap_or_else(|e| e.into_inner());
            dp.stagger_queue
                .enqueue(now_ms, stagger_ms, None, target, upstream_sock, data)
        };
        if ok {
            self.stagger_notify.notify_one();
        }
        ok
    }

    fn is_association_alive(&self, assoc_id: u64) -> bool {
        self.associations
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&assoc_id)
    }

    #[cfg(feature = "vpn-client")]
    fn current_flow_fec_params(&self) -> (GameFecMode, u64) {
        let dp = self.dataplane.lock().unwrap_or_else(|e| e.into_inner());
        let mode = if dp.budget_throttled {
            GameFecMode::Off
        } else {
            dp.effective_wire_mode
        };
        (mode, dp.policy_epoch)
    }

    fn process_outbound_packet_with_target(
        &self,
        dst_host: Option<&str>,
        dst_addr: Option<SocketAddr>,
        is_udp: bool,
        matched_game_profile: bool,
        payload: &[u8],
        now_ms: u64,
        stagger_target: Option<SocketAddr>,
        assoc_id: Option<u64>,
        flow: Option<&Arc<FlowShared>>,
    ) -> Result<OutboundGameDispatch> {
        #[cfg(feature = "vpn-client")]
        {
            let class = classify_game_traffic(&TrafficClassifyInput {
                is_daemon_or_overlay: false,
                is_udp,
                dst_host,
                dst_ip: dst_addr.map(|a| a.ip()),
                dst_port: dst_addr.map(|a| a.port()).unwrap_or(0),
                process_name: None,
                matched_game_server_cidr: false,
                matched_voice_port_or_host: false,
                matched_game_profile,
            });
            if class == GameTrafficClass::BulkCdn || dst_host.is_some_and(is_bulk_cdn_host) {
                self.counters
                    .bulk_cdn_bypassed
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(OutboundGameDispatch::BulkCdnBypass(payload.to_vec()));
            }
            if !class.allows_game_fec() {
                return Ok(OutboundGameDispatch::DirectPassthrough(vec![
                    payload.to_vec(),
                ]));
            }
            if payload.len() > GAME_DEFAULT_SAFE_MAX_PAYLOAD as usize {
                bail!(
                    "game UDP payload {} exceeds safe MTU cap {}",
                    payload.len(),
                    GAME_DEFAULT_SAFE_MAX_PAYLOAD
                );
            }

            let mut updated_fec_label: Option<String> = None;
            let (
                budget_throttled,
                effective_policy,
                effective_wire_mode,
                policy_epoch,
                dual_path_available,
            ) = {
                let mut dp = self.dataplane.lock().unwrap_or_else(|e| e.into_inner());
                let allow_redundancy = dp
                    .budget_guard
                    .observe_and_allow_redundancy(now_ms, payload.len());
                if !allow_redundancy {
                    if !dp.budget_throttled {
                        dp.budget_throttled = true;
                        dp.effective_policy = GameFecPolicy::Off;
                        dp.effective_wire_mode = GameFecMode::Off;
                        dp.policy_epoch = dp.policy_epoch.wrapping_add(1);
                        updated_fec_label = Some("off(budget_throttled)".to_string());
                    }
                    if dp.encoder.mode() != GameFecMode::Off {
                        let _ = dp.encoder.set_mode_flushing(GameFecMode::Off)?;
                    }
                } else if dp.budget_throttled {
                    // Automatic recovery once redundancy budget refills / cools down (`P1-06`).
                    dp.budget_throttled = false;
                    let policy = dp.configured_policy;
                    let has_backup = dp.dual_path_available;
                    let label = dp.apply_policy(policy, has_backup)?;
                    updated_fec_label = Some(label);
                }
                (
                    dp.budget_throttled,
                    dp.effective_policy,
                    dp.effective_wire_mode,
                    dp.policy_epoch,
                    dp.dual_path_available,
                )
            };

            let effective_wire_mode = if let Some(flow_entry) = flow {
                // Honor negotiated server capabilities on this MHGS1 session!
                let accepted = flow_entry.accepted_features.load(Ordering::Acquire) as u16;
                if accepted == 0 {
                    effective_wire_mode
                } else {
                    match effective_wire_mode {
                        GameFecMode::RsParity { .. } if (accepted & GAME_FEAT_RS_FEC) == 0 => {
                            if (accepted & GAME_FEAT_XOR_FEC) != 0 {
                                GameFecMode::xor_parity(4).unwrap_or(GameFecMode::Off)
                            } else {
                                GameFecMode::Off
                            }
                        }
                        GameFecMode::XorParity { .. } if (accepted & GAME_FEAT_XOR_FEC) == 0 => {
                            GameFecMode::Off
                        }
                        GameFecMode::DualDuplicate
                            if (accepted & (GAME_FEAT_DUAL_PATH | GAME_FEAT_STAGGERED_BURST))
                                == 0 =>
                        {
                            GameFecMode::Off
                        }
                        other => other,
                    }
                }
            } else {
                effective_wire_mode
            };

            let frames = if let Some(flow_entry) = flow
                && let Some(dst_key) = dst_addr
            {
                let mut table = flow_entry
                    .per_dst_fec
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let f = table.get_or_insert_mut(dst_key, effective_wire_mode, policy_epoch);
                if f.wire_mode != effective_wire_mode || f.policy_epoch != policy_epoch {
                    let _ = f.encoder.set_mode_flushing(effective_wire_mode)?;
                    f.wire_mode = effective_wire_mode;
                    f.policy_epoch = policy_epoch;
                    f.pending_group_since_ms = None;
                }
                let encoded = f.encoder.encode_packet(payload)?;
                if f.encoder.has_pending_fec_group() {
                    f.pending_group_since_ms.get_or_insert(now_ms);
                } else {
                    f.pending_group_since_ms = None;
                }
                encoded
            } else {
                let mut dp = self.dataplane.lock().unwrap_or_else(|e| e.into_inner());
                dp.encoder.encode_packet(payload)?
            };

            self.counters.raw_sent.fetch_add(1, Ordering::Relaxed);
            self.counters
                .window_outbound_pkts
                .fetch_add(1, Ordering::Relaxed);

            let dispatch = if budget_throttled {
                OutboundGameDispatch::FecProtected {
                    primary_frames: frames,
                    backup_frames: Vec::new(),
                    staggered_queued: 0,
                }
            } else {
                match effective_policy {
                    GameFecPolicy::DualPathRace if frames.len() == 2 && dual_path_available => {
                        let mut it = frames.into_iter();
                        let p0 = it.next().unwrap();
                        let p1 = it.next().unwrap();
                        OutboundGameDispatch::FecProtected {
                            primary_frames: vec![p0],
                            backup_frames: vec![p1],
                            staggered_queued: 0,
                        }
                    }
                    GameFecPolicy::StaggeredBurst { stagger_ms } if frames.len() == 2 => {
                        let mut it = frames.into_iter();
                        let p0 = it.next().unwrap();
                        let p1 = it.next().unwrap();
                        let resolved_target = stagger_target
                            .or_else(|| {
                                let rt = self.route.read().unwrap_or_else(|e| e.into_inner());
                                rt.active_primary_udp.or(rt.active_exit_udp)
                            })
                            .filter(|t| t.port() != 0);
                        let queued = if let Some(target) = resolved_target {
                            let prefer_ns = self.should_use_netstack_for_target(target);
                            let up_sock = flow.and_then(|f| f.socket_for_target(target, prefer_ns));
                            // Wrap staggered duplicate in MHGS1 inline envelope when on an active session!
                            let wire_p1 = if let Some(f) = flow
                                && let Some(orig_dst) = dst_addr
                            {
                                let sid = f.session_id.load(Ordering::Acquire);
                                if sid != 0 {
                                    match encode_game_udp_inline(sid, orig_dst, &p1) {
                                        Ok(w) => Some(w),
                                        Err(_) => None,
                                    }
                                } else {
                                    None
                                }
                            } else {
                                Some(p1)
                            };
                            if let Some(stagger_bytes) = wire_p1 {
                                let ok = self.enqueue_staggered_if_associated(
                                    now_ms,
                                    stagger_ms,
                                    assoc_id,
                                    target,
                                    up_sock,
                                    stagger_bytes,
                                );
                                usize::from(ok)
                            } else {
                                0
                            }
                        } else {
                            0
                        };
                        OutboundGameDispatch::FecProtected {
                            primary_frames: vec![p0],
                            backup_frames: Vec::new(),
                            staggered_queued: queued,
                        }
                    }
                    _ => OutboundGameDispatch::FecProtected {
                        primary_frames: frames,
                        backup_frames: Vec::new(),
                        staggered_queued: 0,
                    },
                }
            };

            if let Some(label) = updated_fec_label {
                self.route
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .fec_mode_active = label;
            }
            Ok(dispatch)
        }
        #[cfg(not(feature = "vpn-client"))]
        {
            let _ = (
                dst_addr,
                is_udp,
                matched_game_profile,
                now_ms,
                stagger_target,
                assoc_id,
                flow,
            );
            if dst_host.is_some_and(is_bulk_cdn_host_fallback) {
                self.counters
                    .bulk_cdn_bypassed
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(OutboundGameDispatch::BulkCdnBypass(payload.to_vec()));
            }
            self.counters.raw_sent.fetch_add(1, Ordering::Relaxed);
            self.counters
                .window_outbound_pkts
                .fetch_add(1, Ordering::Relaxed);
            Ok(OutboundGameDispatch::DirectPassthrough(vec![
                payload.to_vec(),
            ]))
        }
    }

    #[cfg(feature = "vpn-client")]
    fn ingest_flow_inbound_mhg1(
        &self,
        flow: &FlowShared,
        remote_src: SocketAddr,
        wire: &[u8],
        now_ms: u64,
    ) -> Result<Vec<Vec<u8>>> {
        let (wire_mode, policy_epoch) = self.current_flow_fec_params();
        let mut table = flow.per_dst_fec.lock().unwrap_or_else(|e| e.into_inner());
        let f = table.get_or_insert_mut(remote_src, wire_mode, policy_epoch);
        let decoded = f.decoder.decode_packet_at(wire, now_ms)?;
        // Pass `raw_sent = 0` so downlink loss uses the receiver's true observed downlink sequence
        // span rather than conflating asymmetric client outbound counts as a downlink denominator!
        let tel = f.decoder.telemetry(0);
        let wire_delta = tel.wire_received.saturating_sub(f.prev_wire_received);
        let rec_delta = tel.fec_recovered.saturating_sub(f.prev_fec_recovered);
        let dup_delta = tel
            .duplicate_dropped
            .saturating_sub(f.prev_duplicate_dropped);
        f.prev_wire_received = tel.wire_received;
        f.prev_fec_recovered = tel.fec_recovered;
        f.prev_duplicate_dropped = tel.duplicate_dropped;
        drop(table);

        self.counters
            .wire_received
            .fetch_add(wire_delta, Ordering::Relaxed);
        self.counters
            .fec_recovered
            .fetch_add(rec_delta, Ordering::Relaxed);
        self.counters
            .duplicate_dropped
            .fetch_add(dup_delta, Ordering::Relaxed);
        self.counters.raw_loss_bps.store(
            (tel.raw_loss_pct.clamp(0.0, 100.0) * 100.0).round() as u64,
            Ordering::Relaxed,
        );
        self.counters.effective_loss_bps.store(
            (tel.effective_loss_pct.clamp(0.0, 100.0) * 100.0).round() as u64,
            Ordering::Relaxed,
        );
        self.counters
            .window_inbound_pkts
            .fetch_add(1, Ordering::Relaxed);
        Ok(decoded.into_iter().map(|p| p.payload).collect())
    }

    #[cfg(feature = "vpn-client")]
    fn ingest_inbound_mhg1(&self, wire: &[u8], now_ms: u64) -> Result<Vec<Vec<u8>>> {
        let mut dp = self.dataplane.lock().unwrap_or_else(|e| e.into_inner());
        let decoded = dp.decoder.decode_packet_at(wire, now_ms)?;
        let raw_sent = self.counters.raw_sent.load(Ordering::Relaxed);
        let tel = dp.decoder.telemetry(raw_sent);
        self.counters
            .wire_received
            .store(tel.wire_received, Ordering::Relaxed);
        self.counters
            .fec_recovered
            .store(tel.fec_recovered, Ordering::Relaxed);
        self.counters
            .duplicate_dropped
            .store(tel.duplicate_dropped, Ordering::Relaxed);
        self.counters.raw_loss_bps.store(
            (tel.raw_loss_pct.clamp(0.0, 100.0) * 100.0).round() as u64,
            Ordering::Relaxed,
        );
        self.counters.effective_loss_bps.store(
            (tel.effective_loss_pct.clamp(0.0, 100.0) * 100.0).round() as u64,
            Ordering::Relaxed,
        );
        self.counters
            .window_inbound_pkts
            .fetch_add(1, Ordering::Relaxed);
        Ok(decoded.into_iter().map(|p| p.payload).collect())
    }

    #[cfg(feature = "vpn-client")]
    fn observe_adaptive_window(&self, sample: AdaptiveWindowSample) -> Result<String> {
        let label = {
            let mut dp = self.dataplane.lock().unwrap_or_else(|e| e.into_inner());
            let _decision = dp.adaptive.observe_window(sample);
            let policy = dp.configured_policy;
            let has_backup = sample.has_independent_second_path || dp.dual_path_available;
            if dp.budget_throttled {
                "off(budget_throttled)".to_string()
            } else {
                dp.apply_policy(policy, has_backup)?
            }
        };
        self.route
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .fec_mode_active = label.clone();
        Ok(label)
    }

    #[cfg(feature = "vpn-client")]
    fn drain_staggered_due_entries(&self, now_ms: u64) -> (Vec<QueuedStaggeredPacket>, Option<u64>) {
        let mut dp = self.dataplane.lock().unwrap_or_else(|e| e.into_inner());
        let due = dp.stagger_queue.drain_due(now_ms);
        let next_due = dp.stagger_queue.next_due_ms();
        (due, next_due)
    }

    #[cfg(feature = "vpn-client")]
    fn drain_staggered_due(&self, now_ms: u64) -> (Vec<(SocketAddr, Vec<u8>)>, Option<u64>) {
        let (due, next_due) = self.drain_staggered_due_entries(now_ms);
        let pairs = due.into_iter().map(|p| (p.target, p.data)).collect();
        (pairs, next_due)
    }

    #[cfg(feature = "vpn-client")]
    fn next_staggered_due_ms(&self) -> Option<u64> {
        self.dataplane
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stagger_queue
            .next_due_ms()
    }

    #[cfg(feature = "vpn-client")]
    fn tick_live_adaptive_and_budget(&self, now_ms: u64) {
        // 0. Evict idle per-flow sockets & reader tasks cleanly (`P0-01`).
        self.evict_idle_flows(now_ms);

        // 1. Check budget-exhaustion cooldown recovery even during quiet intervals (`P1-06`).
        let restored_label = {
            let mut dp = self.dataplane.lock().unwrap_or_else(|e| e.into_inner());
            if dp.budget_throttled && dp.budget_guard.observe_and_allow_redundancy(now_ms, 0) {
                dp.budget_throttled = false;
                let policy = dp.configured_policy;
                let has_backup = dp.dual_path_available;
                dp.apply_policy(policy, has_backup).ok()
            } else {
                None
            }
        };
        if let Some(label) = restored_label {
            self.route
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .fec_mode_active = label;
        }

        // 2. Refresh match_exit_pinned expiry when idle TTL elapses (`P1-05`).
        if !self.is_match_active(now_ms) {
            let mut rt = self.route.write().unwrap_or_else(|e| e.into_inner());
            if rt.match_exit_pinned {
                rt.match_exit_pinned = false;
            }
        }

        // 3. Feed real 1-second traffic loss observations into AdaptiveFecController (`P1-06`).
        let out_pkts = self.counters.window_outbound_pkts.swap(0, Ordering::Relaxed);
        let in_pkts = self.counters.window_inbound_pkts.swap(0, Ordering::Relaxed);
        if out_pkts == 0 && in_pkts == 0 {
            return;
        }
        let cur_recovered = self.counters.fec_recovered.load(Ordering::Relaxed);
        let prev_recovered = self
            .counters
            .prev_window_fec_recovered
            .swap(cur_recovered, Ordering::Relaxed);
        let recovered_delta = cur_recovered.saturating_sub(prev_recovered);
        let loss_pct = (self.counters.raw_loss_bps.load(Ordering::Relaxed) as f64) / 100.0;
        let has_backup = self
            .route
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .has_distinct_dual_path();
        let rtt_inflation_ms = {
            let cache = self.probe_cache.read().unwrap_or_else(|e| e.into_inner());
            match (cache.rtt_ms, cache.baseline_rtt_ms) {
                (Some(cur), Some(base)) if cur > base => cur - base,
                _ => 0.0,
            }
        };
        let sample = AdaptiveWindowSample {
            loss_pct,
            burst_loss_detected: recovered_delta >= 2 || loss_pct >= 3.0,
            pps: out_pkts.max(in_pkts) as f64,
            rtt_inflation_ms,
            has_independent_second_path: has_backup,
        };
        let _ = self.observe_adaptive_window(sample);
    }

    fn telemetry_snapshot(&self) -> GameAccelLiveTelemetry {
        let rt = self.route.read().unwrap_or_else(|e| e.into_inner()).clone();
        let cache = self
            .probe_cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        self.telemetry_snapshot_from_parts(rt, cache)
    }

    fn telemetry_snapshot_from_parts(
        &self,
        rt: ActiveRouteSnapshot,
        cache: CachedProbeMeasurements,
    ) -> GameAccelLiveTelemetry {

        let fec_recovered = self.counters.fec_recovered.load(Ordering::Relaxed);
        let duplicate_dropped = self.counters.duplicate_dropped.load(Ordering::Relaxed);
        let raw_sent = self.counters.raw_sent.load(Ordering::Relaxed);
        let wire_received = self.counters.wire_received.load(Ordering::Relaxed);
        let bulk_cdn_bypassed = self.counters.bulk_cdn_bypassed.load(Ordering::Relaxed);

        let atomic_raw_loss = (self.counters.raw_loss_bps.load(Ordering::Relaxed) as f64) / 100.0;
        let atomic_eff_loss =
            (self.counters.effective_loss_bps.load(Ordering::Relaxed) as f64) / 100.0;

        let (raw_loss_pct, effective_loss_pct) = if wire_received > 0 || raw_sent > 0 {
            (round1(atomic_raw_loss), round1(atomic_eff_loss))
        } else if let Some(probe_loss) = cache.raw_loss_pct {
            (round1(probe_loss), round1(probe_loss))
        } else {
            (0.0, 0.0)
        };

        let fec_recovery_rate_pct = if raw_loss_pct > 0.0 && raw_loss_pct >= effective_loss_pct {
            round1(((raw_loss_pct - effective_loss_pct) * 100.0 / raw_loss_pct).clamp(0.0, 100.0))
        } else if fec_recovered > 0 && effective_loss_pct == 0.0 {
            100.0
        } else {
            0.0
        };

        let game_score = cache.game_score.or_else(|| {
            let rtt = cache.rtt_ms?;
            let jitter = cache.jitter_ms.unwrap_or(0.0);
            Some(round1(compute_score_compat(rtt, jitter, effective_loss_pct)))
        });

        let live_match_pinned =
            rt.match_exit_pinned && self.is_match_active(now_unix_ms()) && rt.active_exit_node.is_some();

        GameAccelLiveTelemetry {
            engine_mode: if rt.engine_mode.is_empty() {
                "stopped".to_string()
            } else {
                rt.engine_mode
            },
            standalone_without_vpn: rt.standalone_without_vpn,
            vpn_running: rt.vpn_running,
            active_primary_entry: rt.active_primary_entry,
            active_backup_entry: rt.active_backup_entry,
            active_exit_node: rt.active_exit_node,
            match_exit_pinned: live_match_pinned,
            fec_mode_active: if rt.fec_mode_active.is_empty() {
                "off".to_string()
            } else {
                rt.fec_mode_active
            },
            fec_recovered_packets: fec_recovered,
            fec_recovery_rate_pct,
            duplicate_dropped,
            raw_loss_pct,
            effective_loss_pct,
            loss_pct: effective_loss_pct,
            rtt_ms: cache.rtt_ms,
            direct_rtt_ms: cache.direct_rtt_ms,
            jitter_ms: cache.jitter_ms,
            game_score,
            nat_type: cache.nat_type,
            nat_mapping: cache.nat_mapping.unwrap_or_else(|| "unknown".to_string()),
            nat_filtering: cache.nat_filtering.unwrap_or_else(|| "unknown".to_string()),
            nat_label: cache.nat_label.unwrap_or_else(|| "Unknown".to_string()),
            bulk_cdn_bypassed_packets: bulk_cdn_bypassed,
            local_udp_endpoint: rt.local_udp_endpoint,
            socks5_endpoint: rt.socks5_endpoint,
            native_game_tproxy_port: rt.native_game_tproxy_port,
            dscp_ef_applied: rt.dscp_ef_applied,
            probed_at_ms: cache.probed_at_ms,
        }
    }
}

/// Pure-Rust zero-Mihomo Game UDP Accelerator runtime.
pub struct GameAccelRuntime {
    core: Arc<GameAccelCore>,
    /// Single serialized lifecycle mutex fencing `reconcile`, `stop`, `shutdown`, and
    /// probe result commit (`P1-04`, `P1-07`).
    lifecycle_lock: AsyncMutex<()>,
    /// Dedicated probe serialization mutex preventing concurrent probes from contaminating
    /// each other's cache writes or returned telemetry snapshots (`P1-07`).
    probe_lock: AsyncMutex<()>,
    /// Permanently latched `true` on daemon `shutdown()` so delayed calls never restart listeners.
    stopped: AtomicBool,
    /// Monotonic lifecycle generation bumped on every state transition.
    reconcile_gen: AtomicU64,
    /// Monotonic adapter instance generation bumped ONLY when the loopback SOCKS5-UDP
    /// adapter actually starts/rebinds or stops (NOT on no-op topology refreshes that
    /// preserve the exact same live adapter socket & credentials, `R6 P1-02`).
    adapter_instance_gen: AtomicU64,
    /// Highest configuration generation applied; older delayed snapshots are ignored (`P1-04`).
    last_config_gen: AtomicU64,
    /// Monotonic counter bumped whenever runtime config mutates, stops, or shuts down (`P1-07`).
    config_change_gen: AtomicU64,
    adapter: AsyncMutex<Option<RunningAdapter>>,
}

impl GameAccelRuntime {
    /// Obtain or lazily create the managed [`GameAccelRuntime`] bound to `vpn_data_dir`.
    pub fn for_data_dir(vpn_data_dir: &Path) -> Arc<Self> {
        let key = registry_key(vpn_data_dir);
        let map_lock = RUNTIME_REGISTRY.get_or_init(|| StdMutex::new(HashMap::new()));
        let mut map = map_lock.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            map.entry(key)
                .or_insert_with(|| Arc::new(Self::new_isolated_inner())),
        )
    }

    /// Create an isolated [`GameAccelRuntime`] (not registered globally — ideal for unit tests).
    pub fn new_isolated() -> Arc<Self> {
        Arc::new(Self::new_isolated_inner())
    }

    fn new_isolated_inner() -> Self {
        Self {
            core: Arc::new(GameAccelCore::new()),
            lifecycle_lock: AsyncMutex::new(()),
            probe_lock: AsyncMutex::new(()),
            stopped: AtomicBool::new(false),
            reconcile_gen: AtomicU64::new(0),
            adapter_instance_gen: AtomicU64::new(0),
            last_config_gen: AtomicU64::new(0),
            config_change_gen: AtomicU64::new(0),
            adapter: AsyncMutex::new(None),
        }
    }

    /// Current monotonic reconciliation generation.
    pub fn reconcile_generation(&self) -> u64 {
        self.reconcile_gen.load(Ordering::Acquire)
    }

    /// Current monotonic loopback adapter instance generation (`R6 P1-02`): changes ONLY when
    /// the live SOCKS5-UDP loopback adapter actually starts/rebinds or stops.
    pub fn adapter_instance_generation(&self) -> u64 {
        self.adapter_instance_gen.load(Ordering::Acquire)
    }

    /// Returns `true` once [`Self::shutdown`] has permanently stopped this runtime.
    pub fn is_shutdown(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// Update live authenticated `MHGS1` credentials (`user_token`, `credential_revision`, `device_id`).
    /// Rotating or clearing credentials immediately tears down active relay sessions so stale
    /// tokens are never reused.
    pub fn set_auth_context(&self, ctx: Option<GameSessionAuthContext>) {
        self.core.set_auth_context(ctx);
    }

    /// Wire the per-org userspace overlay netstack handle receiver so Windows/OS-free overlay
    /// hosts route `MHGP` probes and `MHGS1`/`MHG1` game relay datagrams directly over the
    /// encrypted in-process WireGuard overlay instead of raw OS UDP sockets.
    #[cfg(feature = "overlay-netstack")]
    pub fn set_overlay_netstack(
        &self,
        org_key: String,
        explicit_netstack: bool,
        handle_rx: tokio::sync::watch::Receiver<Option<tunnel_core::overlay::netstack::NetstackHandle>>,
    ) {
        self.core
            .set_overlay_netstack(org_key, explicit_netstack, handle_rx);
    }

    /// Explicitly mark live match UDP activity so `pin_during_match` pins the current exit for
    /// `MATCH_ACTIVITY_TTL_MS` (also triggered automatically on every live game UDP packet).
    pub fn mark_match_activity(&self, now_ms: u64) {
        self.core.mark_match_activity(now_ms);
    }

    /// Explicitly end match pinning (e.g. match finished or manual route change).
    pub fn end_match(&self) {
        self.core.end_match();
    }

    /// Total staggered duplicate frames transmitted by the live staggered queue drain.
    pub fn staggered_sent_count(&self) -> u64 {
        self.core.counters.staggered_sent.load(Ordering::Relaxed)
    }

    /// Number of currently active authenticated SOCKS5 TCP control sessions.
    pub fn active_socks5_session_count(&self) -> usize {
        self.core.active_sessions.load(Ordering::Acquire)
    }

    /// Number of currently active per-flow ephemeral upstream relay sockets.
    #[cfg(test)]
    pub fn active_flow_count(&self) -> usize {
        self.core
            .flows
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Number of pending staggered burst copies currently queued.
    #[cfg(all(test, feature = "vpn-client"))]
    pub fn pending_staggered_count(&self) -> usize {
        self.core
            .dataplane
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stagger_queue
            .len()
    }

    /// Reconcile the live Pure-Rust Game UDP Runtime against `cfg`, `vpn_running`, and
    /// available HarborFabric Entry/Exit candidates.
    ///
    /// Serialized under `lifecycle_lock` and fenced against permanent `shutdown()`.
    pub async fn reconcile(
        &self,
        cfg: GameAccelRuntimeConfig,
        vpn_running: bool,
        entries: &[GameNodeDescriptor],
        exits: &[GameNodeDescriptor],
    ) -> Result<GameAccelLiveTelemetry> {
        self.reconcile_at_config_gen(None, cfg, vpn_running, entries, exits)
            .await
    }

    /// Reconcile guarded by an optional monotonic `config_gen`: if a newer config generation
    /// has already been reconciled, stale delayed snapshots are ignored fail-closed (`P1-04`).
    pub async fn reconcile_at_config_gen(
        &self,
        config_gen: Option<u64>,
        cfg: GameAccelRuntimeConfig,
        vpn_running: bool,
        entries: &[GameNodeDescriptor],
        exits: &[GameNodeDescriptor],
    ) -> Result<GameAccelLiveTelemetry> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        if let Some(cfg_gen) = config_gen {
            let prev = self.last_config_gen.load(Ordering::Acquire);
            if cfg_gen < prev {
                tracing::debug!(
                    stale_gen = cfg_gen,
                    current_gen = prev,
                    "ignoring stale GameAccelRuntime reconcile snapshot"
                );
                return Ok(self.telemetry_snapshot());
            }
            self.last_config_gen.store(cfg_gen, Ordering::Release);
        }
        self.reconcile_gen.fetch_add(1, Ordering::AcqRel);

        if self.stopped.load(Ordering::Acquire) {
            self.stop_adapter_locked().await;
            let mut rt = self.core.route.write().unwrap_or_else(|e| e.into_inner());
            rt.clear_stopped();
            rt.vpn_running = vpn_running;
            drop(rt);
            return Ok(self.telemetry_snapshot());
        }

        let prev_cfg = self
            .core
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let manual_exit_changed = prev_cfg.exit_node_id != cfg.exit_node_id
            || !prev_cfg.exit_region.eq_ignore_ascii_case(&cfg.exit_region)
            || !cfg.pin_during_match;
        if manual_exit_changed {
            // Manual exit change or disabling `pin_during_match` immediately breaks any stale pin (`P1-05`).
            self.core.end_match();
        }

        let was_running = self.adapter.lock().await.is_some();
        let should_run = cfg.enabled && (cfg.standalone_without_vpn || vpn_running);
        // P1-07: Bump `config_change_gen` on ANY config change, disable, or running-state
        // transition (including VPN-only disconnect/reconnect when `standalone_without_vpn=false`)
        // so delayed probes from an earlier active epoch can NEVER pass generation checks.
        if prev_cfg != cfg || !should_run || was_running != should_run {
            self.config_change_gen.fetch_add(1, Ordering::AcqRel);
        }
        *self.core.config.write().unwrap_or_else(|e| e.into_inner()) = cfg.clone();

        if !should_run {
            self.stop_adapter_locked().await;
            self.core.end_match();
            #[cfg(feature = "vpn-client")]
            {
                let mut dp = self.core.dataplane.lock().unwrap_or_else(|e| e.into_inner());
                dp.budget_throttled = false;
                dp.budget_guard = RedundancyBudgetGuard::default();
                dp.dual_path_available = false;
                dp.configured_policy = GameFecPolicy::Off;
                dp.effective_policy = GameFecPolicy::Off;
                dp.effective_wire_mode = GameFecMode::Off;
                dp.policy_epoch = dp.policy_epoch.wrapping_add(1);
                let _ = dp.encoder.set_mode_flushing(GameFecMode::Off);
            }
            // Clear ALL retained active route IDs and UDP endpoints when disabled/stopped so
            // disabled probes NEVER read stale retained telemetry IDs (`P1-07`).
            let mut rt = self.core.route.write().unwrap_or_else(|e| e.into_inner());
            rt.clear_stopped();
            rt.standalone_without_vpn = cfg.standalone_without_vpn;
            rt.vpn_running = vpn_running;
            rt.native_game_tproxy_port = cfg.native_game_tproxy_port;
            drop(rt);
            return Ok(self.telemetry_snapshot());
        }

        // Validate FEC policy BEFORE starting/mutating live adapter so errors fail closed.
        #[cfg(feature = "vpn-client")]
        let parsed_policy = config_to_fec_policy(&cfg)?;

        // Ensure loopback authenticated SOCKS5-UDP + live forwarding UDP adapter is running.
        let adapter_info = self.ensure_adapter_started_locked().await?;

        // Resolve independent Entry (Primary + Optional Backup) × Pinned Exit (`P1-05`).
        let (primary_entry, backup_entry, exit_node, match_pinned) =
            self.resolve_independent_route(&cfg, entries, exits, manual_exit_changed);

        let effective_backup_entry = if cfg.dual_path_enabled {
            backup_entry
        } else {
            None
        };
        let active_primary_udp = resolve_entry_node_udp_async(primary_entry.as_deref(), entries).await;
        let active_backup_udp = if cfg.dual_path_enabled {
            resolve_entry_node_udp_async(effective_backup_entry.as_deref(), entries).await
        } else {
            None
        };
        let active_exit_udp = resolve_exit_node_udp_async(exit_node.as_deref(), exits).await;

        // `dual_path_available` MUST require resolved, distinct primary & backup UDP endpoints (`P0-01`).
        let has_backup = cfg.dual_path_enabled
            && effective_backup_entry.is_some()
            && active_primary_udp.is_some()
            && active_backup_udp.is_some()
            && active_backup_udp != active_primary_udp;

        // Preserve active budget throttling across ordinary reconciles/GETs until budget cooldown
        // completes via `observe_and_allow_redundancy(now_ms, 0)` (`P1-06`).
        #[cfg(feature = "vpn-client")]
        let fec_mode_active = {
            let mut dp = self.core.dataplane.lock().unwrap_or_else(|e| e.into_inner());
            let now_ms = now_unix_ms();
            if dp.budget_throttled && parsed_policy != GameFecPolicy::Off {
                if dp.budget_guard.observe_and_allow_redundancy(now_ms, 0) {
                    dp.budget_throttled = false;
                    dp.apply_policy(parsed_policy, has_backup)?
                } else {
                    dp.configured_policy = parsed_policy;
                    dp.dual_path_available = has_backup;
                    dp.effective_policy = GameFecPolicy::Off;
                    if dp.effective_wire_mode != GameFecMode::Off {
                        dp.effective_wire_mode = GameFecMode::Off;
                        dp.policy_epoch = dp.policy_epoch.wrapping_add(1);
                    }
                    if dp.encoder.mode() != GameFecMode::Off {
                        let _ = dp.encoder.set_mode_flushing(GameFecMode::Off)?;
                    }
                    "off(budget_throttled)".to_string()
                }
            } else {
                if parsed_policy == GameFecPolicy::Off {
                    dp.budget_throttled = false;
                }
                dp.apply_policy(parsed_policy, has_backup)?
            }
        };
        #[cfg(not(feature = "vpn-client"))]
        let fec_mode_active = {
            let _ = has_backup;
            format_fallback_fec_label(&cfg)
        };

        let engine_mode = if vpn_running {
            "coexist_with_mihomo".to_string()
        } else {
            "pure_rust_native".to_string()
        };

        {
            let mut rt = self.core.route.write().unwrap_or_else(|e| e.into_inner());
            rt.engine_mode = engine_mode;
            rt.standalone_without_vpn = cfg.standalone_without_vpn;
            rt.vpn_running = vpn_running;
            rt.active_primary_entry = primary_entry;
            rt.active_backup_entry = effective_backup_entry;
            rt.active_exit_node = exit_node;
            rt.active_primary_udp = active_primary_udp;
            rt.active_backup_udp = active_backup_udp;
            rt.active_exit_udp = active_exit_udp;
            rt.match_exit_pinned = match_pinned;
            rt.fec_mode_active = fec_mode_active;
            rt.native_game_tproxy_port = cfg.native_game_tproxy_port;
            rt.local_udp_endpoint = Some(adapter_info.local_udp_addr.to_string());
            rt.socks5_endpoint = Some(adapter_info.socks5_tcp_addr.to_string());
            rt.dscp_ef_applied = adapter_info.dscp_ef_applied;
        }

        Ok(self.telemetry_snapshot())
    }

    /// Stop the local UDP / SOCKS5-UDP adapter cleanly (reversible by subsequent `reconcile`).
    pub async fn stop(&self) {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.reconcile_gen.fetch_add(1, Ordering::AcqRel);
        self.config_change_gen.fetch_add(1, Ordering::AcqRel);
        self.stop_adapter_locked().await;
        self.core.end_match();
        #[cfg(feature = "vpn-client")]
        {
            let mut dp = self.core.dataplane.lock().unwrap_or_else(|e| e.into_inner());
            dp.budget_throttled = false;
            dp.budget_guard = RedundancyBudgetGuard::default();
            dp.dual_path_available = false;
            dp.configured_policy = GameFecPolicy::Off;
            dp.effective_policy = GameFecPolicy::Off;
            dp.effective_wire_mode = GameFecMode::Off;
            dp.policy_epoch = dp.policy_epoch.wrapping_add(1);
            let _ = dp.encoder.set_mode_flushing(GameFecMode::Off);
        }
        let mut rt = self.core.route.write().unwrap_or_else(|e| e.into_inner());
        rt.clear_stopped();
    }

    /// Permanently shut down the runtime (called on daemon `VpnRuntimeManager::shutdown()`).
    /// Latches `stopped = true` under `lifecycle_lock` so no delayed `GET` or `reconcile()` can
    /// ever restart the adapter (`P1-04`).
    pub async fn shutdown(&self) {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.stopped.store(true, Ordering::Release);
        self.reconcile_gen.fetch_add(1, Ordering::AcqRel);
        self.config_change_gen.fetch_add(1, Ordering::AcqRel);
        self.stop_adapter_locked().await;
        self.core.end_match();
        #[cfg(feature = "vpn-client")]
        {
            let mut dp = self.core.dataplane.lock().unwrap_or_else(|e| e.into_inner());
            dp.budget_throttled = false;
            dp.budget_guard = RedundancyBudgetGuard::default();
            dp.dual_path_available = false;
            dp.configured_policy = GameFecPolicy::Off;
            dp.effective_policy = GameFecPolicy::Off;
            dp.effective_wire_mode = GameFecMode::Off;
            dp.policy_epoch = dp.policy_epoch.wrapping_add(1);
            let _ = dp.encoder.set_mode_flushing(GameFecMode::Off);
        }
        let mut rt = self.core.route.write().unwrap_or_else(|e| e.into_inner());
        rt.clear_stopped();
    }

    /// Inspect live loopback adapter coordinates & ephemeral SOCKS5 credentials when running.
    pub async fn adapter_info(&self) -> Option<LoopbackAdapterInfo> {
        self.adapter
            .lock()
            .await
            .as_ref()
            .map(|running| running.info.clone())
    }

    async fn stop_adapter_locked(&self) {
        if let Some(running) = self.adapter.lock().await.take() {
            self.adapter_instance_gen.fetch_add(1, Ordering::AcqRel);
            running.stop().await;
        }
        self.core.clear_all_associations();
        self.core.active_sessions.store(0, Ordering::Release);
    }

    async fn ensure_adapter_started_locked(&self) -> Result<LoopbackAdapterInfo> {
        let mut guard = self.adapter.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.info.clone());
        }

        let udp_sock = Arc::new(
            UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .context("bind pure-Rust game UDP relay socket on 127.0.0.1:0")?,
        );
        #[cfg(feature = "vpn-client")]
        let dscp_ef_applied = set_udp_dscp_ef(&udp_sock);
        #[cfg(not(feature = "vpn-client"))]
        let dscp_ef_applied = false;

        let local_udp_addr = udp_sock.local_addr()?;

        let tcp_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .context("bind loopback authenticated SOCKS5-UDP control listener on 127.0.0.1:0")?;
        let socks5_tcp_addr = tcp_listener.local_addr()?;

        let mut cred_bytes = [0u8; 24];
        rand::rng().fill_bytes(&mut cred_bytes);
        let username = format!("mhg-{}", hex::encode(&cred_bytes[..8]));
        let password = hex::encode(&cred_bytes[8..]);

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_notify = Arc::new(Notify::new());

        // Task 1: Bounded, tracked loopback authenticated SOCKS5 UDP ASSOCIATE listener (`P1-01`/`P1-02`)
        let tcp_stop = Arc::clone(&stop_flag);
        let tcp_notify = Arc::clone(&stop_notify);
        let tcp_core = Arc::clone(&self.core);
        let auth_user = Arc::new(username.clone());
        let auth_pass = Arc::new(password.clone());
        let tcp_task = tokio::spawn(async move {
            let mut session_tasks: JoinSet<()> = JoinSet::new();
            loop {
                if tcp_stop.load(Ordering::Acquire) {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = tcp_notify.notified() => break,
                    Some(_) = session_tasks.join_next(), if !session_tasks.is_empty() => {}
                    accept_res = tcp_listener.accept() => {
                        let Ok((stream, peer)) = accept_res else {
                            break;
                        };
                        while session_tasks.try_join_next().is_some() {}
                        if !peer.ip().is_loopback() || session_tasks.len() >= MAX_SOCKS5_SESSIONS {
                            drop(stream);
                            continue;
                        }
                        let u = Arc::clone(&auth_user);
                        let p = Arc::clone(&auth_pass);
                        let sess_notify = Arc::clone(&tcp_notify);
                        let sess_core = Arc::clone(&tcp_core);
                        session_tasks.spawn(async move {
                            sess_core.active_sessions.fetch_add(1, Ordering::AcqRel);
                            let _ = handle_socks5_udp_associate_session(
                                stream,
                                peer,
                                &u,
                                &p,
                                sess_notify,
                                Arc::clone(&sess_core),
                            )
                            .await;
                            sess_core.active_sessions.fetch_sub(1, Ordering::AcqRel);
                        });
                    }
                }
            }
            session_tasks.abort_all();
            while session_tasks.join_next().await.is_some() {}
            tcp_core.clear_all_associations();
        });

        // Task 2: Live Pure-Rust SOCKS5 UDP relay + per-flow ephemeral upstream sockets & isolated
        // FEC streams + true Dual-Path delivery + association-gated Staggered Drain + Bulk CDN
        // bypass + Adaptive Loss loop (`P0-01`, `P1-02`, `P1-06`).
        let udp_stop = Arc::clone(&stop_flag);
        let udp_notify = Arc::clone(&stop_notify);
        let udp_sock_loop = Arc::clone(&udp_sock);
        let udp_core = Arc::clone(&self.core);
        let udp_task = tokio::spawn(async move {
            let mut local_buf = vec![0u8; 4096];
            let mut adaptive_tick = tokio::time::interval(Duration::from_secs(1));
            adaptive_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            adaptive_tick.tick().await; // consume immediate first tick

            let stagger_notify = Arc::clone(&udp_core.stagger_notify);

            loop {
                if udp_stop.load(Ordering::Acquire) {
                    break;
                }

                #[cfg(feature = "vpn-client")]
                let stagger_sleep_dur: Option<Duration> = udp_core
                    .next_staggered_due_ms()
                    .map(|due| Duration::from_millis(due.saturating_sub(now_unix_ms())));
                #[cfg(not(feature = "vpn-client"))]
                let stagger_sleep_dur: Option<Duration> = None;

                let has_stagger_due = stagger_sleep_dur.is_some();
                let stagger_wait =
                    tokio::time::sleep(stagger_sleep_dur.unwrap_or(Duration::from_secs(3600)));

                tokio::select! {
                    biased;
                    _ = udp_notify.notified() => break,
                    _ = stagger_wait, if has_stagger_due => {
                        #[cfg(feature = "vpn-client")]
                        {
                            let (due, _) = udp_core.drain_staggered_due_entries(now_unix_ms());
                            for item in due {
                                // Re-verify live SOCKS5 association immediately before transmitting (`P1-02`).
                                if let Some(aid) = item.assoc_id
                                    && !udp_core.is_association_alive(aid)
                                {
                                    continue;
                                }
                                if let Some(sock) = item.upstream_sock {
                                    let allow_frag = item.data.len()
                                        > GAME_OVERLAY_MAX_UDP_WIRE_BYTES
                                        && item.data.len() >= 8
                                        && {
                                            let sid = u64::from_be_bytes(
                                                item.data[0..8].try_into().unwrap(),
                                            );
                                            udp_core
                                                .flows
                                                .read()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .values()
                                                .any(|f| {
                                                    f.shared.session_id.load(Ordering::Acquire)
                                                        == sid
                                                        && (f
                                                            .shared
                                                            .accepted_features
                                                            .load(Ordering::Acquire)
                                                            as u16
                                                            & GAME_FEAT_FRAGMENT)
                                                            != 0
                                                })
                                        };
                                    if sock
                                        .send_mhgs1_wire(
                                            &item.data,
                                            item.target,
                                            allow_frag,
                                            &udp_core.next_frag_id,
                                        )
                                        .await
                                        .is_ok()
                                    {
                                        udp_core.counters.staggered_sent.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                        }
                    }
                    _ = stagger_notify.notified(), if !has_stagger_due => {
                        // Wake loop to arm precise stagger timer immediately.
                    }
                    _ = adaptive_tick.tick() => {
                        #[cfg(feature = "vpn-client")]
                        udp_core.tick_live_adaptive_and_budget(now_unix_ms());
                        #[cfg(not(feature = "vpn-client"))]
                        udp_core.evict_idle_flows(now_unix_ms());
                    }
                    recv_res = udp_sock_loop.recv_from(&mut local_buf) => {
                        let Ok((n, peer)) = recv_res else {
                            continue;
                        };
                        if !peer.ip().is_loopback() || n == 0 {
                            continue;
                        }
                        let pkt = &local_buf[..n];

                        // Direct local MHGP UDP echo responder when explicitly targeted.
                        // All authenticated SOCKS5 UDP relay traffic is served strictly on each
                        // session's dedicated loopback UDP socket (`P0-01` — zero shared-socket
                        // arrival-order ambiguity).
                        #[cfg(feature = "vpn-client")]
                        if n >= 4 && pkt[0..4] == MHGP_PROBE_MAGIC {
                            if let Ok(req) = meshharbor_vpn_core::game_session::GameUdpProbePacket::decode(pkt)
                                && !req.is_response
                                && let Ok(resp) = req.to_response().encode()
                            {
                                let _ = udp_sock_loop.send_to(&resp, peer).await;
                            }
                            continue;
                        }
                        #[cfg(not(feature = "vpn-client"))]
                        let _ = pkt;
                        tracing::debug!(
                            peer = %peer,
                            "dropped non-probe datagram on shared UDP socket; SOCKS5 UDP requires per-session BND port"
                        );
                    }
                }
            }

            udp_core.clear_all_associations();
        });

        let info = LoopbackAdapterInfo {
            local_udp_addr,
            socks5_tcp_addr,
            username,
            password,
            dscp_ef_applied,
        };
        *guard = Some(RunningAdapter {
            info: info.clone(),
            stop_flag,
            stop_notify,
            tasks: vec![tcp_task, udp_task],
        });
        self.adapter_instance_gen.fetch_add(1, Ordering::AcqRel);
        Ok(info)
    }

    fn resolve_independent_route(
        &self,
        cfg: &GameAccelRuntimeConfig,
        entries: &[GameNodeDescriptor],
        exits: &[GameNodeDescriptor],
        manual_exit_changed: bool,
    ) -> (Option<String>, Option<String>, Option<String>, bool) {
        let now_ms = now_unix_ms();
        let in_match =
            !manual_exit_changed && cfg.pin_during_match && self.core.is_match_active(now_ms);
        let prev_active_exit = if manual_exit_changed {
            None
        } else {
            self.core
                .route
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .active_exit_node
                .clone()
        };

        #[cfg(feature = "vpn-client")]
        {
            if !entries.is_empty() && !exits.is_empty() {
                let entry_cands: Vec<GameRouteCandidate> = entries
                    .iter()
                    .map(|n| descriptor_to_route_candidate(n, 25.0))
                    .collect();
                let exit_cands: Vec<GameRouteCandidate> = exits
                    .iter()
                    .map(|n| descriptor_to_route_candidate(n, 45.0))
                    .collect();

                let entry_pref = GameAccelEntrySelection {
                    mode: if cfg.entry_mode.eq_ignore_ascii_case("manual") {
                        GameEntryMode::Manual
                    } else {
                        GameEntryMode::Auto
                    },
                    primary_entry_id: cfg.primary_entry_id.clone(),
                    backup_entry_id: cfg.backup_entry_id.clone(),
                };
                let exit_pref = GameAccelExitSelection {
                    mode: if cfg.exit_node_id.is_some() {
                        GameExitMode::Manual
                    } else {
                        GameExitMode::Auto
                    },
                    exit_region: cfg.exit_region.clone(),
                    exit_node_id: cfg.exit_node_id.clone(),
                    pin_during_match: cfg.pin_during_match,
                };

                let mut dp = self.core.dataplane.lock().unwrap_or_else(|e| e.into_inner());
                if manual_exit_changed {
                    // Reset route selector exit hysteresis so explicit manual exit/region takes effect immediately (`P1-05`).
                    dp.route_selector = GameRouteSelector::new();
                }
                return match dp.route_selector.select(
                    &entry_pref,
                    &exit_pref,
                    &entry_cands,
                    &exit_cands,
                    in_match,
                ) {
                    Ok(sel) => (
                        Some(sel.primary_entry_id),
                        sel.backup_entry_id,
                        Some(sel.exit_node_id),
                        sel.match_pinned,
                    ),
                    Err(e) => {
                        // Degraded route when topology exists but no healthy candidate is available:
                        // NEVER silently fall back to an unavailable configured node ID (`P1-05`)!
                        tracing::warn!(%e, "game route selector found no healthy entry/exit candidates");
                        (None, None, None, false)
                    }
                };
            }
        }

        // Partial topology (or non-`vpn-client` build): NEVER fabricate unverified configured
        // entry/exit IDs when that side's topology list is empty (`P1-05`).
        let (primary, backup) = if entries.is_empty() {
            (None, None)
        } else {
            let mut online_entries: Vec<&GameNodeDescriptor> =
                entries.iter().filter(|n| n.online).collect();
            online_entries.sort_by(|a, b| {
                descriptor_rank_score(a, 25.0)
                    .total_cmp(&descriptor_rank_score(b, 25.0))
                    .then(a.id.cmp(&b.id))
            });
            let primary_node = if cfg.entry_mode.eq_ignore_ascii_case("manual") {
                cfg.primary_entry_id
                    .as_deref()
                    .and_then(|wanted| online_entries.iter().copied().find(|n| n.id == wanted))
                    .or_else(|| online_entries.first().copied())
            } else {
                online_entries.first().copied()
            };
            let primary_id = primary_node.map(|n| n.id.clone());
            let backup_id = if let Some(pnode) = primary_node {
                let wanted_backup = if cfg.entry_mode.eq_ignore_ascii_case("manual") {
                    cfg.backup_entry_id.as_deref().and_then(|wanted| {
                        online_entries
                            .iter()
                            .copied()
                            .find(|n| n.id == wanted && n.id != pnode.id)
                    })
                } else {
                    None
                };
                wanted_backup
                    .or_else(|| {
                        let others: Vec<&GameNodeDescriptor> = online_entries
                            .iter()
                            .copied()
                            .filter(|n| n.id != pnode.id)
                            .collect();
                        if let Some(ref p_grp) = pnode.carrier_group {
                            others
                                .iter()
                                .copied()
                                .find(|n| n.carrier_group.as_deref() != Some(p_grp.as_str()))
                                .or_else(|| others.first().copied())
                        } else {
                            others.first().copied()
                        }
                    })
                    .map(|n| n.id.clone())
            } else {
                None
            };
            (primary_id, backup_id)
        };

        let (exit, pinned) = if exits.is_empty() {
            (None, false)
        } else {
            let mut online_exits: Vec<&GameNodeDescriptor> =
                exits.iter().filter(|n| n.online).collect();
            online_exits.sort_by(|a, b| {
                descriptor_rank_score(a, 45.0)
                    .total_cmp(&descriptor_rank_score(b, 45.0))
                    .then(a.id.cmp(&b.id))
            });

            // Preserve currently pinned exit during an active match ONLY if verified healthy in `exits` (`P1-05`).
            if in_match
                && let Some(ref pinned_id) = prev_active_exit
                && online_exits.iter().any(|n| n.id == *pinned_id)
            {
                (Some(pinned_id.clone()), true)
            } else {
                let chosen = cfg
                    .exit_node_id
                    .as_deref()
                    .and_then(|wanted| online_exits.iter().copied().find(|n| n.id == wanted))
                    .or_else(|| {
                        let region_norm = cfg.exit_region.trim().to_ascii_lowercase();
                        if !region_norm.is_empty() && region_norm != "auto" {
                            online_exits
                                .iter()
                                .copied()
                                .find(|n| n.region.eq_ignore_ascii_case(&region_norm))
                                .or_else(|| online_exits.first().copied())
                        } else {
                            online_exits.first().copied()
                        }
                    })
                    .map(|n| n.id.clone());
                let is_pinned = in_match && chosen.is_some();
                (chosen, is_pinned)
            }
        };

        (primary, backup, exit, pinned)
    }

    /// Classify & encode one outbound packet through the pure-Rust Game UDP pipeline.
    ///
    /// Enforces ordered traffic separation BEFORE FEC:
    /// 1. Known Bulk CDN / Patch domains (`steamcontent.com`, `download.epicgames.com`,
    ///    `blzddist*`, `riotcdn*`, etc.) ALWAYS bypass game FEC with **0 FEC bytes** and
    ///    increment `bulk_cdn_bypassed_packets`!
    /// 2. Interactive match UDP passes through the active `GameFecEncoder` (`Off`, `XorParity`,
    ///    `RsParity(k,r)`, `DualPathRace`, `StaggeredBurst`), guarded by `RedundancyBudgetGuard`
    ///    with automatic recovery once budget refills.
    pub fn process_outbound_packet(
        &self,
        dst_host: Option<&str>,
        is_udp: bool,
        matched_game_profile: bool,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<OutboundGameDispatch> {
        let primary_target = {
            let rt = self.core.route.read().unwrap_or_else(|e| e.into_inner());
            rt.active_primary_udp.or(rt.active_exit_udp)
        };
        self.core.process_outbound_packet_with_target(
            dst_host,
            primary_target,
            is_udp,
            matched_game_profile,
            payload,
            now_ms,
            primary_target,
            None,
            None,
        )
    }

    /// Drain due staggered packets directly (used by live UDP loop and deterministic tests).
    #[cfg(feature = "vpn-client")]
    pub fn drain_staggered_due(&self, now_ms: u64) -> Vec<(SocketAddr, Vec<u8>)> {
        self.core.drain_staggered_due(now_ms).0
    }

    /// Decode one received `MHG1` wire frame and update live atomic FEC/loss telemetry.
    #[cfg(feature = "vpn-client")]
    pub fn ingest_inbound_mhg1(&self, wire: &[u8], now_ms: u64) -> Result<Vec<Vec<u8>>> {
        self.core.ingest_inbound_mhg1(wire, now_ms)
    }

    /// Feed a 1-second directional telemetry window into the live [`AdaptiveFecController`]
    /// and update `fec_mode_active` immediately when adaptive mode is configured.
    #[cfg(feature = "vpn-client")]
    pub fn observe_adaptive_window(&self, sample: AdaptiveWindowSample) -> Result<String> {
        self.core.observe_adaptive_window(sample)
    }

    /// Execute a REAL native `MHGP` UDP Echo probe AND REAL RFC 8489/5780 Fresh-Socket STUN
    /// NAT behavior probe against the ACTUAL selected path (NEVER silently falling back to
    /// loopback or returning stale cached measurements on failure!).
    pub async fn run_real_probe(
        &self,
        req: GameProbeRequest,
        selected_path_udp_target: Option<SocketAddr>,
    ) -> GameProbeOutcome {
        let start_config_gen = self.last_config_gen.load(Ordering::Acquire);
        let start_change_gen = self.config_change_gen.load(Ordering::Acquire);
        let _probe_guard = self.probe_lock.lock().await;

        let cfg = self
            .core
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        #[cfg_attr(not(feature = "vpn-client"), allow(unused_variables))]
        let count = req
            .probe_count
            .unwrap_or(DEFAULT_PROBE_COUNT)
            .clamp(1, MAX_PROBE_COUNT);
        #[cfg_attr(not(feature = "vpn-client"), allow(unused_variables))]
        let timeout = Duration::from_millis(
            req.timeout_ms
                .unwrap_or(DEFAULT_PROBE_TIMEOUT_MS)
                .clamp(50, MAX_PROBE_TIMEOUT_MS),
        );

        let mut notes: Vec<String> = Vec::new();
        #[cfg_attr(not(feature = "vpn-client"), allow(unused_mut))]
        let mut udp_echo_measured = false;
        #[cfg_attr(not(feature = "vpn-client"), allow(unused_mut))]
        let mut stun_measured = false;

        // 1. Resolve UDP Echo target strictly: explicit request > configured target > selected active path.
        let explicit_udp_req = req
            .udp_target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let udp_target_str = explicit_udp_req.clone().or_else(|| {
            cfg.udp_probe_target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });

        let resolved_udp = match udp_target_str {
            Some(ref s) => resolve_socket_addr(s).await,
            None => selected_path_udp_target,
        };
        let udp_target_used = resolved_udp.map(|a| a.to_string());

        #[cfg_attr(not(feature = "vpn-client"), allow(unused_mut))]
        let mut measured_rtt: Option<f64> = None;
        #[cfg_attr(not(feature = "vpn-client"), allow(unused_mut))]
        let mut measured_jitter: Option<f64> = None;
        #[cfg_attr(not(feature = "vpn-client"), allow(unused_mut))]
        let mut measured_loss: Option<f64> = None;
        #[cfg_attr(not(feature = "vpn-client"), allow(unused_mut))]
        let mut measured_score: Option<f64> = None;
        #[cfg_attr(not(feature = "vpn-client"), allow(unused_mut))]
        let mut measured_direct_rtt: Option<f64> = None;
        #[cfg(feature = "vpn-client")]
        let mut udp_probe_sent: u32 = 0;

        #[cfg(feature = "vpn-client")]
        if let Some(target_addr) = resolved_udp {
            let probe_res = if self.core.should_use_netstack_for_target(target_addr) {
                #[cfg(feature = "overlay-netstack")]
                {
                    if let Some(ns) = self.core.active_netstack_handle() {
                        probe_udp_echo_rtt_via_netstack(&ns, target_addr, count, timeout).await
                    } else {
                        Err(anyhow::anyhow!(
                            "overlay userspace netstack is not active yet for {target_addr}"
                        ))
                    }
                }
                #[cfg(not(feature = "overlay-netstack"))]
                {
                    probe_udp_echo_rtt(target_addr, count, timeout).await
                }
            } else {
                probe_udp_echo_rtt(target_addr, count, timeout).await
            };
            match probe_res {
                Ok(report) => {
                    udp_probe_sent = report.sent;
                    if report.received > 0 && report.rtt_avg_ms.is_finite() {
                        udp_echo_measured = true;
                        measured_rtt = Some(round1(report.rtt_avg_ms));
                        measured_jitter = Some(round1(report.jitter_ms));
                        measured_loss = Some(round1(report.loss_pct));
                        measured_score = Some(round1(report.score));
                    } else {
                        measured_loss = Some(100.0);
                        notes.push(format!(
                            "UDP echo target {target_addr} returned 0/{} replies",
                            report.sent
                        ));
                    }
                }
                Err(e) => notes.push(format!("UDP echo probe failed: {e}")),
            }
        } else {
            notes.push(
                "No selected-path MHGP UDP echo endpoint configured or available".to_string(),
            );
        }

        #[cfg(not(feature = "vpn-client"))]
        if let Some(target_addr) = resolved_udp {
            notes.push(format!(
                "vpn-client feature disabled; skipped MHGP UDP echo against {target_addr}"
            ));
        }

        // Optional direct UDP baseline target for vs-Direct RTT delta comparison
        #[cfg(feature = "vpn-client")]
        if let Some(direct_raw) = req
            .direct_udp_target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && let Some(direct_addr) = resolve_socket_addr(direct_raw).await
            && let Ok(direct_rep) = probe_udp_echo_rtt(direct_addr, count.min(6), timeout).await
            && direct_rep.received > 0
            && direct_rep.rtt_avg_ms.is_finite()
        {
            measured_direct_rtt = Some(round1(direct_rep.rtt_avg_ms));
        }

        // 2. Real RFC 8489 + RFC 5780 Fresh-Socket STUN NAT Behavior Discovery
        #[cfg_attr(not(feature = "vpn-client"), allow(unused_variables))]
        let explicit_stun = req
            .stun_server
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                cfg.stun_server
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            });
        let stun_attempted = explicit_stun.is_some() || !req.skip_default_stun;

        #[cfg_attr(not(feature = "vpn-client"), allow(unused_mut))]
        let mut stun_server_used: Option<String> = None;
        #[cfg(feature = "vpn-client")]
        let stun_report: Option<StunNatReport> = {
            let candidates: Vec<String> = if let Some(s) = explicit_stun {
                vec![s]
            } else if req.skip_default_stun {
                Vec::new()
            } else {
                vec![
                    "stun.miwifi.com:3478".to_string(),
                    "stun.cloudflare.com:3478".to_string(),
                    "stun.l.google.com:19302".to_string(),
                ]
            };
            let mut found = None;
            for cand in candidates {
                if let Some(addr) = resolve_socket_addr(&cand).await {
                    stun_server_used = Some(addr.to_string());
                    match probe_stun_nat_behavior(addr, timeout).await {
                        Ok(rep) => {
                            if rep.public_endpoint.is_some() || rep.rfc5780_supported {
                                stun_measured = true;
                                found = Some(rep);
                                break;
                            }
                        }
                        Err(e) => notes.push(format!("STUN probe ({cand}) error: {e}")),
                    }
                } else {
                    notes.push(format!("STUN server ({cand}) could not be resolved"));
                }
            }
            found
        };

        // 3. Generation-fenced atomic commit (`P1-07`):
        //    - Acquire `lifecycle_lock` ONLY for this brief in-memory commit step (never during
        //      network I/O) so disable/reconfig never stalls on slow probes and delayed probes
        //      can NEVER race past disable to mutate `dataplane` or `probe_cache`.
        //    - Construct returned `telemetry` atomically from the exact `probe_cache` state
        //      written under `probe_cache.write()` so a failed probe can NEVER return `ok: false`
        //      alongside a concurrent probe's non-null `probed_at_ms`/`rtt_ms`.
        let now_ms = now_unix_ms();
        let ok = udp_echo_measured;

        let _lifecycle = self.lifecycle_lock.lock().await;
        let current_config_gen = self.last_config_gen.load(Ordering::Acquire);
        let current_change_gen = self.config_change_gen.load(Ordering::Acquire);
        let still_enabled = !self.stopped.load(Ordering::Acquire)
            && self
                .core
                .config
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .enabled
            && self
                .core
                .route
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .engine_mode
                != "stopped";
        if current_config_gen != start_config_gen
            || current_change_gen != start_change_gen
            || !still_enabled
        {
            notes.push(
                "probe result discarded: runtime was disabled or reconfigured during measurement"
                    .to_string(),
            );
            let telemetry = self.telemetry_snapshot();
            return GameProbeOutcome {
                ok: false,
                udp_echo_measured: false,
                stun_measured: false,
                udp_target_used,
                stun_server_used,
                telemetry,
                notes,
            };
        }

        // Feed verified probe loss — INCLUDING complete 100% probe loss (`sent > 0`, 0 replies) —
        // into the live adaptive FEC controller (`P1-06`).
        #[cfg(feature = "vpn-client")]
        if udp_echo_measured || (udp_probe_sent > 0 && measured_loss == Some(100.0)) {
            let loss_pct = measured_loss.unwrap_or(0.0);
            let has_backup = self
                .core
                .route
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .has_distinct_dual_path();
            let _ = self.observe_adaptive_window(AdaptiveWindowSample {
                loss_pct,
                burst_loss_detected: loss_pct >= 3.0,
                pps: 60.0,
                rtt_inflation_ms: 0.0,
                has_independent_second_path: has_backup,
            });
        }

        let rt_snap = self
            .core
            .route
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let cache_snap = {
            let mut cache = self
                .core
                .probe_cache
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if udp_echo_measured {
                cache.rtt_ms = measured_rtt;
                if let Some(rtt) = measured_rtt {
                    cache.baseline_rtt_ms = Some(match cache.baseline_rtt_ms {
                        Some(prev) => prev.min(rtt),
                        None => rtt,
                    });
                }
                cache.jitter_ms = measured_jitter;
                cache.raw_loss_pct = measured_loss;
                cache.game_score = measured_score;
                if measured_direct_rtt.is_some() {
                    cache.direct_rtt_ms = measured_direct_rtt;
                } else if req.direct_udp_target.is_some() {
                    cache.direct_rtt_ms = None;
                }
            } else {
                // Clear stale UDP measurements instead of presenting old RTT/jitter/loss as fresh (`P1-07`)!
                cache.rtt_ms = None;
                cache.baseline_rtt_ms = None;
                cache.jitter_ms = None;
                cache.raw_loss_pct = measured_loss;
                cache.game_score = None;
                cache.direct_rtt_ms = measured_direct_rtt;
            }
            #[cfg(feature = "vpn-client")]
            if let Some(ref rep) = stun_report {
                let (nat_type, nat_label) = classify_stun_nat_display(rep);
                cache.nat_type = nat_type;
                cache.nat_mapping = Some(stun_mapping_wire(rep.mapping).to_string());
                cache.nat_filtering = Some(stun_filtering_wire(rep.filtering).to_string());
                cache.nat_label = Some(nat_label);
            } else if stun_attempted || !udp_echo_measured {
                cache.nat_type = GameNatType::Unknown;
                cache.nat_mapping = None;
                cache.nat_filtering = None;
                cache.nat_label = None;
            }
            #[cfg(not(feature = "vpn-client"))]
            if stun_attempted || !udp_echo_measured {
                cache.nat_type = GameNatType::Unknown;
                cache.nat_mapping = None;
                cache.nat_filtering = None;
                cache.nat_label = None;
            }
            cache.probed_at_ms = if udp_echo_measured { Some(now_ms) } else { None };
            cache.clone()
        };

        let telemetry = self
            .core
            .telemetry_snapshot_from_parts(rt_snap, cache_snap);
        GameProbeOutcome {
            ok,
            udp_echo_measured,
            stun_measured,
            udp_target_used,
            stun_server_used,
            telemetry,
            notes,
        }
    }

    /// Lock-free snapshot of live telemetry combining route state, atomic FEC counters, and
    /// verified UDP Echo / RFC 5780 STUN probe measurements.
    pub fn telemetry_snapshot(&self) -> GameAccelLiveTelemetry {
        self.core.telemetry_snapshot()
    }
}

#[cfg(all(feature = "vpn-client", feature = "overlay-netstack"))]
async fn probe_udp_echo_rtt_via_netstack(
    netstack: &tunnel_core::overlay::netstack::NetstackHandle,
    target: SocketAddr,
    count: u32,
    per_probe_timeout: Duration,
) -> Result<UdpEchoProbeReport> {
    let mut sock = netstack
        .udp_bind()
        .await
        .context("bind userspace netstack UDP socket for MHGP probe")?;
    let sent = count.clamp(1, 64);
    let mut probe_id_bytes = [0u8; 4];
    rand::rng().fill_bytes(&mut probe_id_bytes);
    let probe_id = u32::from_be_bytes(probe_id_bytes);

    let epoch = std::time::Instant::now();
    let mut rtts_ms: Vec<f64> = Vec::with_capacity(sent as usize);
    let mut jitter_ms = 0.0f64;
    let mut prev_rtt: Option<f64> = None;
    let mut tx_buf = Vec::with_capacity(MHGP_PROBE_HEADER_LEN);

    for seq in 0..sent {
        let send_us = epoch.elapsed().as_micros() as u64;
        let pkt = GameUdpProbePacket::request(probe_id, 0, seq, send_us, 0);
        tx_buf.clear();
        pkt.encode_append(&mut tx_buf)?;
        sock.send_to(&tx_buf, target).await?;

        let deadline = tokio::time::Instant::now() + per_probe_timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, sock.recv_from()).await {
                Ok(Ok((data, _src))) => {
                    if let Ok(resp) = GameUdpProbePacket::decode(&data)
                        && resp.is_response
                        && resp.probe_id == probe_id
                        && resp.seq == seq
                    {
                        let now_us = epoch.elapsed().as_micros() as u64;
                        let rtt_ms = (now_us.saturating_sub(resp.send_timestamp_us) as f64) / 1000.0;
                        if let Some(prev) = prev_rtt {
                            let delta = (rtt_ms - prev).abs();
                            jitter_ms += (delta - jitter_ms) / 16.0;
                        }
                        prev_rtt = Some(rtt_ms);
                        rtts_ms.push(rtt_ms);
                        break;
                    }
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }
    }

    let received = rtts_ms.len() as u32;
    let loss_pct = ((sent - received) as f64) * 100.0 / (sent as f64);
    if rtts_ms.is_empty() {
        return Ok(UdpEchoProbeReport {
            sent,
            received: 0,
            rtt_min_ms: f64::INFINITY,
            rtt_avg_ms: f64::INFINITY,
            rtt_p95_ms: f64::INFINITY,
            jitter_ms: 0.0,
            loss_pct: 100.0,
            score: compute_game_route_score(10_000.0, 0.0, 100.0),
            sufficient_samples: sent >= 10,
        });
    }

    rtts_ms.sort_by(f64::total_cmp);
    let rtt_min_ms = rtts_ms[0];
    let rtt_avg_ms = rtts_ms.iter().sum::<f64>() / (rtts_ms.len() as f64);
    let p95_idx = (((rtts_ms.len() as f64) * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(rtts_ms.len() - 1);
    let rtt_p95_ms = rtts_ms[p95_idx];
    let score = compute_game_route_score(rtt_avg_ms, jitter_ms, loss_pct);

    Ok(UdpEchoProbeReport {
        sent,
        received,
        rtt_min_ms,
        rtt_avg_ms,
        rtt_p95_ms,
        jitter_ms,
        loss_pct,
        score,
        sufficient_samples: sent >= 10,
    })
}

async fn bind_upstream_udp_for_target(
    target: SocketAddr,
    udp_core: &Arc<GameAccelCore>,
) -> Result<(UpstreamUdpSender, UpstreamUdpReceiver)> {
    if udp_core.should_use_netstack_for_target(target) {
        #[cfg(feature = "overlay-netstack")]
        {
            let Some(ns) = udp_core.active_netstack_handle() else {
                bail!("overlay userspace netstack is not active yet for {target}");
            };
            let sock = ns
                .udp_bind()
                .await
                .with_context(|| format!("bind userspace netstack UDP socket for {target}"))?;
            let sender = UpstreamUdpSender::Netstack(sock.sender());
            return Ok((sender, UpstreamUdpReceiver::Netstack(sock)));
        }
    }

    let bind_addr = if target.is_ipv6() {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    };
    let sock = Arc::new(
        UdpSocket::bind(bind_addr)
            .await
            .with_context(|| format!("bind OS game UDP socket on {bind_addr}"))?,
    );
    #[cfg(feature = "vpn-client")]
    let _ = set_udp_dscp_ef(&sock);
    Ok((
        UpstreamUdpSender::Os(Arc::clone(&sock)),
        UpstreamUdpReceiver::Os(sock),
    ))
}

/// Obtain an upstream socket matching `target`'s IP address family & overlay transport, lazily
/// binding and registering a companion reader socket for mixed IPv4/IPv6 paths (`P0-01`).
async fn resolve_flow_socket_for_target(
    flow: &Arc<FlowShared>,
    target: SocketAddr,
    udp_core: &Arc<GameAccelCore>,
    udp_sock_loop: &Arc<UdpSocket>,
    udp_notify: &Arc<Notify>,
    flow_readers: &mut JoinSet<()>,
) -> Option<UpstreamUdpSender> {
    let prefer_ns = udp_core.should_use_netstack_for_target(target);
    if let Some(existing) = flow.socket_for_target(target, prefer_ns) {
        return Some(existing);
    }
    bind_and_attach_companion_socket(flow, target, udp_core, udp_sock_loop, udp_notify, flow_readers).await
}

/// Obtain a dedicated backup upstream socket (distinct from primary `upstream_sock`) for
/// `DualPathRace` backup attachment (`RegisterBackupPeer`) and mixed IPv4/IPv6 dual paths.
async fn resolve_backup_socket_for_target(
    flow: &Arc<FlowShared>,
    target: SocketAddr,
    udp_core: &Arc<GameAccelCore>,
    udp_sock_loop: &Arc<UdpSocket>,
    udp_notify: &Arc<Notify>,
    flow_readers: &mut JoinSet<()>,
) -> Option<UpstreamUdpSender> {
    let prefer_ns = udp_core.should_use_netstack_for_target(target);
    if let Some(existing) = flow
        .backup_upstream_sock
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .filter(|s| s.supports_target(target, prefer_ns))
        .cloned()
    {
        return Some(existing);
    }
    bind_and_attach_companion_socket(flow, target, udp_core, udp_sock_loop, udp_notify, flow_readers).await
}

async fn bind_and_attach_companion_socket(
    flow: &Arc<FlowShared>,
    target: SocketAddr,
    udp_core: &Arc<GameAccelCore>,
    udp_sock_loop: &Arc<UdpSocket>,
    udp_notify: &Arc<Notify>,
    flow_readers: &mut JoinSet<()>,
) -> Option<UpstreamUdpSender> {
    let (comp_sock, comp_rx) = match bind_upstream_udp_for_target(target, udp_core).await {
        Ok(pair) => pair,
        Err(e) => {
            tracing::warn!(
                target = %target,
                error = %e,
                "failed to bind companion game UDP socket; degrading cleanly"
            );
            return None;
        }
    };
    let reader_shared = Arc::clone(flow);
    let reader_core = Arc::clone(udp_core);
    let reader_client_sock = Arc::clone(udp_sock_loop);
    let reader_stop = Arc::clone(udp_notify);
    let comp_abort = flow_readers.spawn(async move {
        run_per_flow_upstream_reader(
            reader_shared,
            comp_rx,
            reader_core,
            reader_client_sock,
            reader_stop,
            false,
        )
        .await;
    });
    udp_core.attach_companion_socket_if_associated(flow, comp_sock, comp_abort)
}

/// Dedicated per-flow upstream UDP reader task:
/// - For `DirectBypass` (Bulk CDN): forwards raw datagrams strictly from `original_dst`.
/// - For `RelaySession` (`MHGS1` + `MHG1`): routes `GameAcceptV1` responses to the serialized
///   handshake, decodes `decode_game_udp_frame` (`InlineAddr` -> per-destination `GameFecDecoder`),
///   NEVER forwards unrecognized/control/stale-session frames to the game client, drives periodic
///   5-second keepalives (< 15s `transit_reconnect_grace`), and flushes overdue 10ms uplink partial
///   FEC groups!
async fn run_per_flow_upstream_reader(
    flow: Arc<FlowShared>,
    mut upstream_sock: UpstreamUdpReceiver,
    core: Arc<GameAccelCore>,
    client_udp_sock: Arc<UdpSocket>,
    stop_notify: Arc<Notify>,
    is_primary_reader: bool,
) {
    let mut up_buf = vec![0u8; 4096];
    let assoc_id = flow.key.assoc_id();
    let client_udp = flow.key.client_udp();
    let direct_dst = match flow.key {
        FlowKey::DirectBypass { original_dst, .. } => Some(original_dst),
        FlowKey::RelaySession { .. } => None,
    };

    #[cfg(feature = "vpn-client")]
    let mut ka_seq: u32 = 0;
    #[cfg(feature = "vpn-client")]
    let mut downlink_reassembler = GameUdpFragmentReassembler::new();
    #[cfg(feature = "vpn-client")]
    let mut ka_tick = tokio::time::interval(GAME_SESSION_KEEPALIVE_INTERVAL);
    #[cfg(feature = "vpn-client")]
    {
        ka_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ka_tick.tick().await;
    }
    #[cfg(feature = "vpn-client")]
    let mut tail_tick = tokio::time::interval(Duration::from_millis(GAME_UPLINK_TAIL_FLUSH_MS));
    #[cfg(feature = "vpn-client")]
    {
        tail_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tail_tick.tick().await;
    }

    let drive_relay_timers = is_primary_reader && direct_dst.is_none();
    #[cfg(not(feature = "vpn-client"))]
    let _ = drive_relay_timers;

    loop {
        #[cfg(feature = "vpn-client")]
        {
            tokio::select! {
                biased;
                _ = stop_notify.notified() => break,
                _ = ka_tick.tick(), if drive_relay_timers => {
                    if !core.is_association_alive(assoc_id) {
                        break;
                    }
                    let sid = flow.session_id.load(Ordering::Acquire);
                    let relay_addr_opt = *flow
                        .active_relay_addr
                        .read()
                        .unwrap_or_else(|e| e.into_inner());
                    if sid != 0
                        && (flow.accepted_features.load(Ordering::Acquire) as u16 & GAME_FEAT_KEEPALIVE) != 0
                        && let Some(relay_addr) = relay_addr_opt
                    {
                        let mut ka_buf = Vec::with_capacity(24);
                        let ts_us = now_unix_ms().saturating_mul(1000);
                        if encode_game_udp_keepalive_into(sid, ka_seq, ts_us, &mut ka_buf).is_ok() {
                            ka_seq = ka_seq.wrapping_add(1);
                            let prefer_ns = core.should_use_netstack_for_target(relay_addr);
                            if let Some(sock) = flow.socket_for_target(relay_addr, prefer_ns) {
                                let _ = sock.send_to(&ka_buf, relay_addr).await;
                            }
                        }
                    }
                }
                _ = tail_tick.tick(), if drive_relay_timers => {
                    if !core.is_association_alive(assoc_id) {
                        break;
                    }
                    let sid = flow.session_id.load(Ordering::Acquire);
                    let relay_addr_opt = *flow
                        .active_relay_addr
                        .read()
                        .unwrap_or_else(|e| e.into_inner());
                    if sid != 0
                        && let Some(relay_addr) = relay_addr_opt
                    {
                        let now_ms = now_unix_ms();
                        let mut flushed_wires: Vec<Vec<u8>> = Vec::new();
                        {
                            let mut table = flow.per_dst_fec.lock().unwrap_or_else(|e| e.into_inner());
                            for (&dst, f) in table.entries.iter_mut() {
                                if let Some(since) = f.pending_group_since_ms
                                    && now_ms.saturating_sub(since) >= GAME_UPLINK_TAIL_FLUSH_MS
                                {
                                    f.pending_group_since_ms = None;
                                    let _ = f.encoder.flush_parity_into(false, |mhg1| {
                                        if let Ok(wire) = encode_game_udp_inline(sid, dst, mhg1) {
                                            flushed_wires.push(wire);
                                        }
                                    });
                                }
                            }
                        }
                        if !flushed_wires.is_empty()
                            && let Some(sock) = flow.socket_for_target(
                                relay_addr,
                                core.should_use_netstack_for_target(relay_addr),
                            )
                        {
                            let allow_frag = (flow.accepted_features.load(Ordering::Acquire) as u16
                                & GAME_FEAT_FRAGMENT)
                                != 0;
                            for w in flushed_wires {
                                let _ = sock
                                    .send_mhgs1_wire(
                                        &w,
                                        relay_addr,
                                        allow_frag,
                                        &core.next_frag_id,
                                    )
                                    .await;
                            }
                        }
                    }
                }
                recv_res = upstream_sock.recv_from(&mut up_buf) => {
                    let Ok((n, up_peer)) = recv_res else {
                        break;
                    };
                    if n == 0 {
                        continue;
                    }
                    if !core.is_association_alive(assoc_id) {
                        break;
                    }
                    if !flow.accepts_peer(up_peer) {
                        continue;
                    }
                    let now_ms = now_unix_ms();
                    flow.touch(now_ms);
                    let up_pkt = &up_buf[..n];

                    // Direct Bulk-CDN bypass flow: raw UDP only from `original_dst`!
                    if let Some(orig) = direct_dst {
                        if up_peer == orig {
                            let reply = build_socks5_udp_datagram(orig, up_pkt);
                            let _ = client_udp_sock.send_to(&reply, client_udp).await;
                        }
                        continue;
                    }

                    // 1. MHGS1 control message: route GameAcceptV1 to active handshake ONLY;
                    //    NEVER forward control messages to the game client!
                    if n >= 4 && up_pkt[0..4] == MHGS_CONTROL_MAGIC {
                        if let Ok(GameControlMsg::GameAccept(acc)) = GameControlMsg::decode(up_pkt) {
                            let waiter = {
                                let mut slot = flow.pending_accept.lock().unwrap_or_else(|e| e.into_inner());
                                match slot.as_ref() {
                                    Some((expected_peer, _)) if *expected_peer == up_peer => {
                                        slot.take().map(|(_, tx)| tx)
                                    }
                                    _ => None,
                                }
                            };
                            if let Some(tx) = waiter {
                                let _ = tx.send(acc);
                            }
                        }
                        continue;
                    }

    // 2. MHGS1 data-plane envelope (`[session_id:8B][dst_id:2B]...`):
                    //    strictly verify session_id and decode MHG1 (reassembling subtype-6
                    //    L7 fragments transparently); DROP malformed/unrecognized bytes!
                    let expected_sid = flow.session_id.load(Ordering::Acquire);
                    if expected_sid == 0 {
                        continue;
                    }
                    let reassembled_owned: Option<Vec<u8>> = match decode_game_udp_frame(up_pkt) {
                        Ok(DecodedGameUdpFrame {
                            session_id: frag_sid,
                            body:
                                GameUdpFrameBody::Fragment {
                                    frag_id,
                                    frag_idx,
                                    frag_total,
                                    chunk,
                                },
                        }) if frag_sid == expected_sid => {
                            match downlink_reassembler.ingest(
                                frag_id,
                                frag_idx,
                                frag_total,
                                chunk,
                                std::time::Instant::now(),
                            ) {
                                Some(full) => Some(full),
                                None => continue,
                            }
                        }
                        Ok(_) => None,
                        Err(_) => continue,
                    };
                    let frame_bytes: &[u8] = reassembled_owned.as_deref().unwrap_or(up_pkt);
                    let Ok(decoded) = decode_game_udp_frame(frame_bytes) else {
                        continue;
                    };
                    if decoded.session_id != expected_sid {
                        continue;
                    }
                    match decoded.body {
                        GameUdpFrameBody::InlineAddr { addr: src_dst, mhg1 } => {
                            if let Ok(payloads) = core.ingest_flow_inbound_mhg1(&flow, src_dst, mhg1, now_ms) {
                                core.mark_match_activity(now_ms);
                                for body in payloads {
                                    if !core.is_association_alive(assoc_id) {
                                        return;
                                    }
                                    let reply = build_socks5_udp_datagram(src_dst, &body);
                                    let _ = client_udp_sock.send_to(&reply, client_udp).await;
                                }
                            }
                        }
                        GameUdpFrameBody::Keepalive { .. }
                        | GameUdpFrameBody::ProbeReq(_)
                        | GameUdpFrameBody::ProbeResp(_)
                        | GameUdpFrameBody::Registered { .. }
                        | GameUdpFrameBody::Fragment { .. } => {
                            // Control/keepalive/probe/unregistered/nested-fragment frames never leak to game client.
                        }
                    }
                }
            }
        }
        #[cfg(not(feature = "vpn-client"))]
        {
            tokio::select! {
                biased;
                _ = stop_notify.notified() => break,
                recv_res = upstream_sock.recv_from(&mut up_buf) => {
                    let Ok((n, up_peer)) = recv_res else {
                        break;
                    };
                    if n == 0 || !core.is_association_alive(assoc_id) || !flow.accepts_peer(up_peer) {
                        continue;
                    }
                    flow.touch(now_unix_ms());
                    if let Some(orig) = direct_dst && up_peer == orig {
                        let reply = build_socks5_udp_datagram(orig, &up_buf[..n]);
                        let _ = client_udp_sock.send_to(&reply, client_udp).await;
                    }
                }
            }
        }
    }
    if is_primary_reader {
        core.evict_flow_if_same(&flow);
    }
}

#[cfg(feature = "vpn-client")]
fn descriptor_to_route_candidate(
    n: &GameNodeDescriptor,
    default_rtt_ms: f64,
) -> GameRouteCandidate {
    let rtt_ms = n
        .rtt_ms
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(default_rtt_ms);
    let jitter_ms = n
        .jitter_ms
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(UNMEASURED_JITTER_RANK_MS);
    let loss_pct = n
        .loss_pct
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(UNMEASURED_LOSS_RANK_PCT);
    GameRouteCandidate {
        node_id: n.id.clone(),
        region: n.region.clone(),
        rtt_ms,
        jitter_ms,
        loss_pct,
        healthy: n.online,
        carrier_group: n.carrier_group.clone(),
    }
}

fn descriptor_rank_score(n: &GameNodeDescriptor, default_rtt_ms: f64) -> f64 {
    let rtt = n
        .rtt_ms
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(default_rtt_ms);
    let jitter = n
        .jitter_ms
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(UNMEASURED_JITTER_RANK_MS);
    let loss = n
        .loss_pct
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(UNMEASURED_LOSS_RANK_PCT);
    compute_score_compat(rtt, jitter, loss)
}

async fn resolve_entry_node_udp_async(
    entry_id: Option<&str>,
    entries: &[GameNodeDescriptor],
) -> Option<SocketAddr> {
    let pid = entry_id?;
    let raw = entries
        .iter()
        .find(|n| n.id == pid && n.online)
        .and_then(|n| n.udp_endpoint.as_deref())?;
    resolve_socket_addr(raw).await
}

async fn resolve_exit_node_udp_async(
    exit_id: Option<&str>,
    exits: &[GameNodeDescriptor],
) -> Option<SocketAddr> {
    let xid = exit_id?;
    let raw = exits
        .iter()
        .find(|n| n.id == xid && n.online)
        .and_then(|n| n.udp_endpoint.as_deref())?;
    resolve_socket_addr(raw).await
}

/// Defense-in-depth transport check: `OpenGameV1` carries raw `user_token` and MUST
/// ONLY be transmitted over verified encrypted overlay (`100.64.0.0/10`,
/// `fd72:6f6f:6d6c::/48`) or loopback UDP — NEVER across public plaintext UDP!
#[cfg(feature = "vpn-client")]
fn is_encrypted_overlay_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback() || (o[0] == 100 && (64..=127).contains(&o[1]))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback() || (s[0] == 0xfd72 && s[1] == 0x6f6f && s[2] == 0x6d6c)
        }
    }
}

/// Ensure `flow` has an authenticated, live `MHGS1` session on `relay_addr` (performing initial
/// `OpenGameV1 -> GameAcceptV1` OR hitless Entry migration when `relay_addr` changes).
/// Serialized per mapping via `flow.handshake_lock`.
#[cfg(feature = "vpn-client")]
async fn ensure_mhgs1_session_open(
    flow: &Arc<FlowShared>,
    relay_addr: SocketAddr,
    pri_sock: &UpstreamUdpSender,
    requested_exit: &str,
    addr_family_v6: bool,
    auth: &GameSessionAuthContext,
    configured_policy: GameFecPolicy,
) -> Option<(u64, u16)> {
    if !is_encrypted_overlay_or_loopback_ip(relay_addr.ip()) {
        tracing::warn!(
            relay = %relay_addr,
            "refusing to transmit MHGS1 OpenGameV1 credentials over unencrypted public UDP"
        );
        return None;
    }
    let cur_sid = flow.session_id.load(Ordering::Acquire);
    let cur_relay = *flow
        .active_relay_addr
        .read()
        .unwrap_or_else(|e| e.into_inner());
    if cur_sid != 0 && cur_relay == Some(relay_addr) {
        let max_p = flow.negotiated_max_payload.load(Ordering::Acquire) as u16;
        return Some((cur_sid, max_p));
    }

    let _hs_guard = flow.handshake_lock.lock().await;
    let cur_sid = flow.session_id.load(Ordering::Acquire);
    let cur_relay = *flow
        .active_relay_addr
        .read()
        .unwrap_or_else(|e| e.into_inner());
    if cur_sid != 0 && cur_relay == Some(relay_addr) {
        let max_p = flow.negotiated_max_payload.load(Ordering::Acquire) as u16;
        return Some((cur_sid, max_p));
    }

    let open_msg = GameControlMsg::OpenGame(OpenGameV1 {
        version: MHGS_VERSION,
        credential_revision: auth.credential_revision,
        user_token: auth.user_token,
        device_id: auth.device_id.clone(),
        requested_exit: requested_exit.to_string(),
        mapping_id: flow.mapping_id,
        addr_family_v6,
        initial_destination: None,
        requested_features: GAME_REQUESTED_FEATURES_ALL,
        requested_max_payload: GAME_DEFAULT_SAFE_MAX_PAYLOAD,
    });
    let Ok(wire_open) = open_msg.encode() else {
        return None;
    };

    flow.record_expected_peer(relay_addr);
    for _attempt in 0..2 {
        let (tx, rx) = tokio::sync::oneshot::channel::<GameAcceptV1>();
        *flow
            .pending_accept
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some((relay_addr, tx));
        if pri_sock.send_to(&wire_open, relay_addr).await.is_err() {
            *flow
                .pending_accept
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            return None;
        }
        match tokio::time::timeout(GAME_OPEN_HANDSHAKE_TIMEOUT, rx).await {
            Ok(Ok(acc)) if acc.is_ok() && acc.session_id != 0 => {
                let effective_max = acc.max_payload.clamp(64, GAME_DEFAULT_SAFE_MAX_PAYLOAD);
                flow.session_id.store(acc.session_id, Ordering::Release);
                flow.negotiated_max_payload
                    .store(effective_max as u64, Ordering::Release);
                flow.accepted_features
                    .store(acc.accepted_features as u64, Ordering::Release);
                *flow
                    .active_relay_addr
                    .write()
                    .unwrap_or_else(|e| e.into_inner()) = Some(relay_addr);
                *flow
                    .registered_backup_addr
                    .write()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                // Sync downlink FEC policy when non-Off so Exit downlink matches client config.
                if configured_policy != GameFecPolicy::Off
                    && let Ok(set_fec) = (GameControlMsg::SetDownlinkFec {
                        session_id: acc.session_id,
                        policy: configured_policy,
                    })
                    .encode()
                {
                    let _ = pri_sock.send_to(&set_fec, relay_addr).await;
                }
                return Some((acc.session_id, effective_max));
            }
            Ok(Ok(acc)) => {
                tracing::debug!(
                    relay = %relay_addr,
                    status = acc.status,
                    msg = %acc.message,
                    "MHGS1 OpenGameV1 rejected by GameRelayServer"
                );
                return None;
            }
            Ok(Err(_)) | Err(_) => {
                *flow
                    .pending_accept
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
            }
        }
    }
    None
}

/// Ensure backup relay socket has an authenticated forwarding path registered:
/// - Same relay (`backup_relay == active_relay`): send `RegisterBackupPeer` directly.
/// - Distinct backup Entry (`backup_relay != active_relay`): establish authenticated backup
///   transit state via `OpenGameV1` carrying `GAME_FEAT_BACKUP_ATTACH` (which registers the
///   backup leg at Exit WITHOUT migrating the primary peer!) and await `GameAcceptV1`
///   confirmation before declaring dual-path available.
#[cfg(feature = "vpn-client")]
async fn ensure_backup_peer_registered(
    flow: &Arc<FlowShared>,
    session_id: u64,
    active_relay: SocketAddr,
    backup_relay: SocketAddr,
    bak_sock: &UpstreamUdpSender,
    requested_exit: &str,
    addr_family_v6: bool,
    auth: &GameSessionAuthContext,
) -> bool {
    if !is_encrypted_overlay_or_loopback_ip(backup_relay.ip()) {
        tracing::warn!(
            backup_relay = %backup_relay,
            "refusing to establish MHGS1 backup leg over unencrypted public UDP"
        );
        return false;
    }
    let already = *flow
        .registered_backup_addr
        .read()
        .unwrap_or_else(|e| e.into_inner())
        == Some(backup_relay);
    if already {
        return true;
    }
    if backup_relay == active_relay {
        flow.record_expected_peer(backup_relay);
        if let Ok(wire) = (GameControlMsg::RegisterBackupPeer {
            session_id,
            backup_peer: None,
        })
        .encode()
            && bak_sock.send_to(&wire, backup_relay).await.is_ok()
        {
            *flow
                .registered_backup_addr
                .write()
                .unwrap_or_else(|e| e.into_inner()) = Some(backup_relay);
            return true;
        }
        return false;
    }

    let _hs_guard = flow.handshake_lock.lock().await;
    if *flow
        .registered_backup_addr
        .read()
        .unwrap_or_else(|e| e.into_inner())
        == Some(backup_relay)
    {
        return true;
    }

    let open_backup = GameControlMsg::OpenGame(OpenGameV1 {
        version: MHGS_VERSION,
        credential_revision: auth.credential_revision,
        user_token: auth.user_token,
        device_id: auth.device_id.clone(),
        requested_exit: requested_exit.to_string(),
        mapping_id: flow.mapping_id,
        addr_family_v6,
        initial_destination: None,
        requested_features: GAME_REQUESTED_FEATURES_ALL | GAME_FEAT_BACKUP_ATTACH,
        requested_max_payload: GAME_DEFAULT_SAFE_MAX_PAYLOAD,
    });
    let Ok(wire_open) = open_backup.encode() else {
        return false;
    };

    flow.record_expected_peer(backup_relay);
    let (tx, rx) = tokio::sync::oneshot::channel::<GameAcceptV1>();
    *flow
        .pending_accept
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some((backup_relay, tx));
    if bak_sock.send_to(&wire_open, backup_relay).await.is_err() {
        *flow
            .pending_accept
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        return false;
    }
    match tokio::time::timeout(GAME_OPEN_HANDSHAKE_TIMEOUT, rx).await {
        Ok(Ok(acc)) if acc.is_ok() && acc.session_id == session_id => {
            *flow
                .registered_backup_addr
                .write()
                .unwrap_or_else(|e| e.into_inner()) = Some(backup_relay);
            true
        }
        _ => {
            *flow
                .pending_accept
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            false
        }
    }
}

/// Dispatch one authenticated SOCKS5 UDP datagram bound to an explicit `assoc_id`:
/// - Bulk CDN hosts bypass the game relay completely (0 FEC bytes, direct UDP to `original_dst`).
/// - Accelerated game UDP authenticates via real `MHGS1` `OpenGameV1` -> `GameAcceptV1` per
///   RFC 4787 mapping `(assoc_id, client_udp, addr_family, exit_node_id)` with isolated
///   per-destination `MHG1` FEC underneath, wrapped in `encode_game_udp_inline`.
/// - Fail-closed when no relay endpoint or auth context is available (NO unaccelerated fallback
///   to `original_dst`!).
async fn process_socks5_udp_datagram(
    assoc_id: u64,
    peer: SocketAddr,
    pkt: &[u8],
    client_reply_sock: &Arc<UdpSocket>,
    udp_core: &Arc<GameAccelCore>,
    udp_notify: &Arc<Notify>,
    flow_readers: &mut JoinSet<()>,
) {
    // Parse & validate SOCKS5 UDP header (rejecting RSV != 0 and FRAG != 0).
    let (target, payload) = match parse_socks5_udp_datagram_target(pkt) {
        Ok(parsed) => parsed,
        Err(e) => {
            tracing::debug!(peer = %peer, %e, "dropped invalid SOCKS5 UDP datagram");
            return;
        }
    };

    let (dst_host_owned, dst_addr) = match &target {
        Socks5UdpTarget::Socket(addr) => (None, Some(*addr)),
        Socks5UdpTarget::Domain(host, port) => {
            let resolved = resolve_host_port(host, *port).await;
            (Some(host.clone()), resolved)
        }
    };

    // NEVER substitute `primary_target` for an unresolved destination domain (`P0-01`).
    let Some(original_dst) = dst_addr else {
        tracing::debug!(
            peer = %peer,
            host = ?dst_host_owned,
            "dropped SOCKS5 UDP datagram with unresolved destination domain"
        );
        return;
    };
    if !udp_core.is_association_alive(assoc_id) {
        return;
    }

    let now_ms = now_unix_ms();

    // 1. Bulk CDN bypass runs BEFORE game relay / FEC (0 FEC bytes, direct UDP to `original_dst`).
    let is_bulk_cdn = dst_host_owned
        .as_deref()
        .is_some_and(is_bulk_cdn_download_domain);
    if is_bulk_cdn {
        udp_core
            .counters
            .bulk_cdn_bypassed
            .fetch_add(1, Ordering::Relaxed);
        let bypass_key = FlowKey::DirectBypass {
            assoc_id,
            client_udp: peer,
            original_dst,
        };
        let bypass_flow = match udp_core.lookup_flow(&bypass_key, now_ms) {
            Some(existing) => existing,
            None => {
                let Ok((up_tx, up_rx)) = bind_upstream_udp_for_target(original_dst, udp_core).await
                else {
                    return;
                };
                let shared = Arc::new(FlowShared {
                    key: bypass_key,
                    mapping_id: 0,
                    upstream_sock: up_tx,
                    backup_upstream_sock: StdMutex::new(None),
                    last_used_ms: AtomicU64::new(now_ms),
                    expected_peers: StdMutex::new(vec![original_dst]),
                    session_id: AtomicU64::new(0),
                    negotiated_max_payload: AtomicU64::new(0),
                    accepted_features: AtomicU64::new(0),
                    active_relay_addr: StdRwLock::new(None),
                    registered_backup_addr: StdRwLock::new(None),
                    handshake_lock: AsyncMutex::new(()),
                    #[cfg(feature = "vpn-client")]
                    pending_accept: StdMutex::new(None),
                    #[cfg(feature = "vpn-client")]
                    per_dst_fec: StdMutex::new(PerDestinationFecTable::new()),
                });
                let reader_shared = Arc::clone(&shared);
                let reader_core = Arc::clone(udp_core);
                let reader_client_sock = Arc::clone(client_reply_sock);
                let reader_stop = Arc::clone(udp_notify);
                let reader_abort = flow_readers.spawn(async move {
                    run_per_flow_upstream_reader(
                        reader_shared,
                        up_rx,
                        reader_core,
                        reader_client_sock,
                        reader_stop,
                        true,
                    )
                    .await;
                });
                let Some(registered) = udp_core
                    .insert_flow_if_associated(Arc::new(FlowEntry::new(shared, reader_abort)))
                else {
                    return;
                };
                registered
            }
        };
        bypass_flow.record_expected_peer(original_dst);
        if let Err(e) = bypass_flow.upstream_sock.send_to(payload, original_dst).await {
            tracing::debug!(dst = %original_dst, error = %e, "bulk CDN bypass UDP send failed");
        }
        return;
    }

    // 2. Accelerated game UDP: fail-closed if no relay endpoint or valid MHGS1 auth context!
    //    NEVER silently fall back to sending unaccelerated UDP to `original_dst`!
    #[cfg(feature = "vpn-client")]
    {
        let (primary_relay, backup_relay, exit_relay, exit_node_id) = {
            let rt = udp_core.route.read().unwrap_or_else(|e| e.into_inner());
            (
                rt.active_primary_udp,
                rt.active_backup_udp,
                rt.active_exit_udp,
                rt.active_exit_node.clone().unwrap_or_default(),
            )
        };
        let Some(send_dst) = primary_relay.or(exit_relay) else {
            tracing::debug!(
                peer = %peer,
                dst = %original_dst,
                "dropped game UDP datagram: no active mhgame1 relay endpoint (fail-closed)"
            );
            return;
        };
        let Some(auth) = udp_core
            .auth_ctx
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .filter(GameSessionAuthContext::is_valid)
        else {
            tracing::debug!(
                peer = %peer,
                dst = %original_dst,
                "dropped game UDP datagram: missing valid MHGS1 auth credentials (fail-closed)"
            );
            return;
        };

        let addr_family_v6 = original_dst.is_ipv6();
        let session_key = FlowKey::RelaySession {
            assoc_id,
            client_udp: peer,
            addr_family_v6,
            exit_node_id: exit_node_id.clone(),
        };
        let flow = match udp_core.lookup_flow(&session_key, now_ms) {
            Some(existing) => existing,
            None => {
                let (up_tx, up_rx) = match bind_upstream_udp_for_target(send_dst, udp_core).await {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(
                            dst = %send_dst,
                            error = %e,
                            "failed to bind upstream game UDP socket for relay session"
                        );
                        return;
                    }
                };
                let mapping_id = udp_core.next_mapping_id.fetch_add(1, Ordering::Relaxed);
                let shared = Arc::new(FlowShared {
                    key: session_key,
                    mapping_id,
                    upstream_sock: up_tx,
                    backup_upstream_sock: StdMutex::new(None),
                    last_used_ms: AtomicU64::new(now_ms),
                    expected_peers: StdMutex::new(Vec::new()),
                    session_id: AtomicU64::new(0),
                    negotiated_max_payload: AtomicU64::new(GAME_DEFAULT_SAFE_MAX_PAYLOAD as u64),
                    accepted_features: AtomicU64::new(0),
                    active_relay_addr: StdRwLock::new(None),
                    registered_backup_addr: StdRwLock::new(None),
                    handshake_lock: AsyncMutex::new(()),
                    pending_accept: StdMutex::new(None),
                    per_dst_fec: StdMutex::new(PerDestinationFecTable::new()),
                });

                let reader_shared = Arc::clone(&shared);
                let reader_core = Arc::clone(udp_core);
                let reader_client_sock = Arc::clone(client_reply_sock);
                let reader_stop = Arc::clone(udp_notify);
                let reader_abort = flow_readers.spawn(async move {
                    run_per_flow_upstream_reader(
                        reader_shared,
                        up_rx,
                        reader_core,
                        reader_client_sock,
                        reader_stop,
                        true,
                    )
                    .await;
                });
                let Some(registered) = udp_core
                    .insert_flow_if_associated(Arc::new(FlowEntry::new(shared, reader_abort)))
                else {
                    return;
                };
                registered
            }
        };

        let Some(pri_sock) = resolve_flow_socket_for_target(
            &flow,
            send_dst,
            udp_core,
            client_reply_sock,
            udp_notify,
            flow_readers,
        )
        .await
        else {
            return;
        };

        let configured_policy = udp_core
            .dataplane
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .configured_policy;

        let Some((session_id, negotiated_max_payload)) = ensure_mhgs1_session_open(
            &flow,
            send_dst,
            &pri_sock,
            &exit_node_id,
            addr_family_v6,
            &auth,
            configured_policy,
        )
        .await
        else {
            return;
        };

        if !udp_core.is_association_alive(assoc_id) {
            return;
        }
        if payload.len() > negotiated_max_payload as usize {
            tracing::debug!(
                peer = %peer,
                len = payload.len(),
                negotiated_max_payload,
                "dropped game UDP payload exceeding negotiated MHGS1 max_payload"
            );
            return;
        }

        let dispatch = match udp_core.process_outbound_packet_with_target(
            dst_host_owned.as_deref(),
            Some(original_dst),
            true,
            true,
            payload,
            now_ms,
            Some(send_dst),
            Some(assoc_id),
            Some(&flow),
        ) {
            Ok(d) => d,
            Err(e) => {
                tracing::debug!(peer = %peer, %e, "dropped outbound game UDP packet");
                return;
            }
        };

        match dispatch {
            OutboundGameDispatch::BulkCdnBypass(_) => {}
            OutboundGameDispatch::DirectPassthrough(_) => {}
            OutboundGameDispatch::FecProtected {
                primary_frames,
                backup_frames,
                ..
            } => {
                udp_core.mark_match_activity(now_ms);
                flow.record_expected_peer(send_dst);
                let allow_frag = (flow.accepted_features.load(Ordering::Acquire) as u16
                    & GAME_FEAT_FRAGMENT)
                    != 0;
                for mhg1 in primary_frames {
                    if let Ok(wire) = encode_game_udp_inline(session_id, original_dst, &mhg1)
                        && let Err(e) = pri_sock
                            .send_mhgs1_wire(&wire, send_dst, allow_frag, &udp_core.next_frag_id)
                            .await
                    {
                        tracing::debug!(
                            dst = %send_dst,
                            error = %e,
                            "primary MHGS1 game UDP relay send failed"
                        );
                    }
                }
                if !backup_frames.is_empty()
                    && (flow.accepted_features.load(Ordering::Acquire) as u16 & GAME_FEAT_DUAL_PATH)
                        != 0
                    && let Some(b_dst) = backup_relay.filter(|&b| b != send_dst)
                    && let Some(bak_sock) = resolve_backup_socket_for_target(
                        &flow,
                        b_dst,
                        udp_core,
                        client_reply_sock,
                        udp_notify,
                        flow_readers,
                    )
                    .await
                {
                    if ensure_backup_peer_registered(
                        &flow,
                        session_id,
                        send_dst,
                        b_dst,
                        &bak_sock,
                        &exit_node_id,
                        addr_family_v6,
                        &auth,
                    )
                    .await
                    {
                        for mhg1 in backup_frames {
                            if let Ok(wire) = encode_game_udp_inline(session_id, original_dst, &mhg1)
                                && let Err(e) = bak_sock
                                    .send_mhgs1_wire(
                                        &wire,
                                        b_dst,
                                        allow_frag,
                                        &udp_core.next_frag_id,
                                    )
                                    .await
                            {
                                tracing::debug!(
                                    dst = %b_dst,
                                    error = %e,
                                    "backup dual-path MHGS1 game UDP relay send failed"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    #[cfg(not(feature = "vpn-client"))]
    {
        let _ = (payload, client_reply_sock, udp_notify, flow_readers);
    }
}

/// Authenticated RFC 1928 + RFC 1929 loopback SOCKS5 `UDP ASSOCIATE` handler.
///
/// Enforces handshake deadline (`SOCKS5_HANDSHAKE_TIMEOUT`), constant-time auth, strict `RSV == 0`
/// validation, loopback-only client binding, **dedicated per-session loopback UDP socket** (eliminating
/// all arrival-order ambiguity across wildcard associations, `P0-01`), and immediate atomic UDP
/// association revocation when TCP closes (`P1-01`, `P1-02`).
async fn handle_socks5_udp_associate_session(
    mut stream: TcpStream,
    tcp_peer: SocketAddr,
    expected_user: &str,
    expected_pass: &str,
    stop_notify: Arc<Notify>,
    core: Arc<GameAccelCore>,
) -> Result<()> {
    let (client_ip, allowed_client_port) = tokio::time::timeout(SOCKS5_HANDSHAKE_TIMEOUT, async {
        // 1. Greeting: [VER=5][NMETHODS][METHODS...]
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != SOCKS5_VERSION || hdr[1] == 0 {
            bail!("invalid SOCKS5 greeting");
        }
        let mut methods = vec![0u8; hdr[1] as usize];
        stream.read_exact(&mut methods).await?;
        if !methods.contains(&SOCKS5_AUTH_USERPASS) {
            let _ = stream.write_all(&[SOCKS5_VERSION, 0xFF]).await;
            bail!("SOCKS5 client does not support username/password auth");
        }
        stream
            .write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_USERPASS])
            .await?;

        // 2. RFC 1929 Username/Password subnegotiation
        let mut auth_hdr = [0u8; 2];
        stream.read_exact(&mut auth_hdr).await?;
        if auth_hdr[0] != 0x01 {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            bail!("unsupported RFC 1929 version");
        }
        let mut ubuf = vec![0u8; auth_hdr[1] as usize];
        stream.read_exact(&mut ubuf).await?;
        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen).await?;
        let mut pbuf = vec![0u8; plen[0] as usize];
        stream.read_exact(&mut pbuf).await?;

        let user_ok = bool::from(ubuf.as_slice().ct_eq(expected_user.as_bytes()));
        let pass_ok = bool::from(pbuf.as_slice().ct_eq(expected_pass.as_bytes()));
        if !(user_ok && pass_ok) {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            bail!("SOCKS5 auth failed");
        }
        stream.write_all(&[0x01, 0x00]).await?;

        // 3. Request: [VER=5][CMD=3][RSV=0][ATYP][ADDR][PORT]
        let mut req_hdr = [0u8; 4];
        stream.read_exact(&mut req_hdr).await?;
        if req_hdr[0] != SOCKS5_VERSION {
            let _ = stream
                .write_all(&[SOCKS5_VERSION, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            bail!("invalid SOCKS5 request version");
        }
        if req_hdr[2] != 0x00 {
            // Strict RFC 1928 RSV == 0x00 validation (`P1-02`).
            let _ = stream
                .write_all(&[SOCKS5_VERSION, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            bail!("invalid SOCKS5 RSV byte 0x{:02x}", req_hdr[2]);
        }
        if req_hdr[1] != SOCKS5_CMD_UDP_ASSOCIATE {
            // Command not supported (0x07)
            let _ = stream
                .write_all(&[SOCKS5_VERSION, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            bail!("only SOCKS5 UDP ASSOCIATE is supported on game adapter");
        }

        let (assoc_ip, assoc_port) = match req_hdr[3] {
            0x01 => {
                let mut raw = [0u8; 6];
                stream.read_exact(&mut raw).await?;
                let ip = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
                let port = u16::from_be_bytes([raw[4], raw[5]]);
                if !ip.is_unspecified() && !ip.is_loopback() {
                    let _ = stream
                        .write_all(&[SOCKS5_VERSION, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    bail!("non-loopback UDP ASSOCIATE client IP rejected");
                }
                let eff_ip = if ip.is_unspecified() {
                    tcp_peer.ip()
                } else {
                    IpAddr::V4(ip)
                };
                (eff_ip, port)
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut raw = vec![0u8; len[0] as usize + 2];
                stream.read_exact(&mut raw).await?;
                let host = std::str::from_utf8(&raw[..len[0] as usize])
                    .map_err(|_| anyhow::anyhow!("invalid UTF-8 SOCKS5 domain"))?;
                let port = u16::from_be_bytes([raw[len[0] as usize], raw[len[0] as usize + 1]]);
                if !host.is_empty() && !host.eq_ignore_ascii_case("localhost") {
                    let _ = stream
                        .write_all(&[SOCKS5_VERSION, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    bail!("non-loopback UDP ASSOCIATE domain rejected");
                }
                (tcp_peer.ip(), port)
            }
            0x04 => {
                let mut raw = [0u8; 18];
                stream.read_exact(&mut raw).await?;
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&raw[..16]);
                let ip = Ipv6Addr::from(oct);
                let port = u16::from_be_bytes([raw[16], raw[17]]);
                if !ip.is_unspecified() && !ip.is_loopback() {
                    let _ = stream
                        .write_all(&[SOCKS5_VERSION, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    bail!("non-loopback IPv6 UDP ASSOCIATE client IP rejected");
                }
                let eff_ip = if ip.is_unspecified() {
                    tcp_peer.ip()
                } else {
                    IpAddr::V6(ip)
                };
                (eff_ip, port)
            }
            _ => {
                let _ = stream
                    .write_all(&[SOCKS5_VERSION, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                bail!("invalid SOCKS5 ATYP");
            }
        };

        Ok::<(IpAddr, u16), anyhow::Error>((assoc_ip, assoc_port))
    })
    .await
    .context("SOCKS5 UDP ASSOCIATE handshake timed out")??;

    // Bind a dedicated per-session loopback UDP socket (`127.0.0.1:0` / `[::1]:0`) so every
    // SOCKS5 `UDP ASSOCIATE` session owns an exclusive local UDP port and exact `assoc_id`
    // regardless of wildcard port (`0`) or datagram arrival order (`P0-01`).
    let bind_loopback = if client_ip.is_ipv6() {
        SocketAddr::from((Ipv6Addr::LOCALHOST, 0))
    } else {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
    };
    let session_udp_sock = Arc::new(
        UdpSocket::bind(bind_loopback)
            .await
            .context("bind dedicated per-session loopback SOCKS5 UDP socket")?,
    );
    #[cfg(feature = "vpn-client")]
    {
        let _ = set_udp_dscp_ef(&session_udp_sock);
    }
    let session_udp_addr = session_udp_sock.local_addr()?;

    // Register live UDP association; RAII guard immediately invalidates on TCP EOF or shutdown!
    let assoc_guard = core.register_association(client_ip, allowed_client_port);
    let assoc_id = assoc_guard.assoc_id;

    // Reply with this session's dedicated bound loopback UDP address (`BND.ADDR:BND.PORT`).
    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[SOCKS5_VERSION, 0x00, 0x00]);
    match session_udp_addr {
        SocketAddr::V4(v4) => {
            reply.push(0x01);
            reply.extend_from_slice(&v4.ip().octets());
            reply.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            reply.push(0x04);
            reply.extend_from_slice(&v6.ip().octets());
            reply.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    stream.write_all(&reply).await?;

    // Serve this session's dedicated UDP socket until TCP EOF or runtime shutdown.
    let mut sink = [0u8; 64];
    let mut local_buf = vec![0u8; 4096];
    let mut flow_readers: JoinSet<()> = JoinSet::new();
    let mut claimed_wildcard_peer: Option<SocketAddr> = None;
    loop {
        tokio::select! {
            biased;
            _ = stop_notify.notified() => break,
            Some(_) = flow_readers.join_next(), if !flow_readers.is_empty() => {}
            res = stream.read(&mut sink) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            recv_res = session_udp_sock.recv_from(&mut local_buf) => {
                let Ok((n, peer)) = recv_res else {
                    continue;
                };
                if !peer.ip().is_loopback() || peer.ip() != client_ip || n == 0 {
                    continue;
                }
                if allowed_client_port != 0 {
                    if peer.port() != allowed_client_port {
                        continue;
                    }
                } else {
                    match claimed_wildcard_peer {
                        Some(bound) if bound != peer => continue,
                        None => {
                            claimed_wildcard_peer = Some(peer);
                        }
                        Some(_) => {}
                    }
                }
                let pkt = &local_buf[..n];
                process_socks5_udp_datagram(
                    assoc_id,
                    peer,
                    pkt,
                    &session_udp_sock,
                    &core,
                    &stop_notify,
                    &mut flow_readers,
                )
                .await;
            }
        }
    }
    drop(assoc_guard);
    flow_readers.abort_all();
    while flow_readers.join_next().await.is_some() {}
    Ok(())
}

/// Parse an RFC 1928 SOCKS5 UDP datagram supporting IPv4 (`0x01`), Domain (`0x03`), and IPv6 (`0x04`),
/// strictly rejecting `RSV != 0` and `FRAG != 0` fragmentation fail-closed.
pub fn parse_socks5_udp_datagram_target(pkt: &[u8]) -> Result<(Socks5UdpTarget, &[u8])> {
    if pkt.len() < 7 {
        bail!("SOCKS5 UDP datagram too short");
    }
    if pkt[0] != 0 || pkt[1] != 0 {
        bail!("invalid SOCKS5 UDP RSV bytes");
    }
    if pkt[2] != 0 {
        bail!(
            "SOCKS5 UDP fragmentation (FRAG={}) is forbidden on low-latency game path",
            pkt[2]
        );
    }
    match pkt[3] {
        0x01 => {
            if pkt.len() < 10 {
                bail!("truncated IPv4 SOCKS5 UDP datagram");
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Ok((
                Socks5UdpTarget::Socket(SocketAddr::new(IpAddr::V4(ip), port)),
                &pkt[10..],
            ))
        }
        0x03 => {
            let dlen = pkt[4] as usize;
            if dlen == 0 || pkt.len() < 5 + dlen + 2 {
                bail!("truncated domain SOCKS5 UDP datagram");
            }
            let host = std::str::from_utf8(&pkt[5..5 + dlen])
                .map_err(|_| anyhow::anyhow!("invalid UTF-8 domain in SOCKS5 UDP datagram"))?;
            let port = u16::from_be_bytes([pkt[5 + dlen], pkt[6 + dlen]]);
            Ok((
                Socks5UdpTarget::Domain(host.to_string(), port),
                &pkt[7 + dlen..],
            ))
        }
        0x04 => {
            if pkt.len() < 22 {
                bail!("truncated IPv6 SOCKS5 UDP datagram");
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&pkt[4..20]);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Ok((
                Socks5UdpTarget::Socket(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port)),
                &pkt[22..],
            ))
        }
        other => bail!("unsupported SOCKS5 UDP ATYP 0x{other:02x}"),
    }
}

/// Validate an IPv4/IPv6 SOCKS5 UDP request datagram, rejecting `FRAG != 0` fragmentation fail-closed.
pub fn parse_socks5_udp_datagram(pkt: &[u8]) -> Result<(SocketAddr, &[u8])> {
    match parse_socks5_udp_datagram_target(pkt)? {
        (Socks5UdpTarget::Socket(addr), body) => Ok((addr, body)),
        (Socks5UdpTarget::Domain(..), _) => {
            bail!("domain ATYP 0x03 requires parse_socks5_udp_datagram_target")
        }
    }
}

/// Build an RFC 1928 SOCKS5 UDP datagram (`RSV=0, FRAG=0, ATYP, DST, PORT, PAYLOAD`).
pub fn build_socks5_udp_datagram(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    match addr {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

/// Build a domain-addressed RFC 1928 SOCKS5 UDP datagram (`ATYP=0x03`).
pub fn build_socks5_udp_domain_datagram(host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>> {
    let hb = host.as_bytes();
    if hb.is_empty() || hb.len() > 255 {
        bail!("invalid SOCKS5 UDP domain length");
    }
    let mut out = Vec::with_capacity(7 + hb.len() + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x03, hb.len() as u8]);
    out.extend_from_slice(hb);
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

async fn resolve_host_port(host: &str, port: u16) -> Option<SocketAddr> {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        return None;
    }
    // RFC 6761: `localhost` and `*.localhost` resolve locally to 127.0.0.1 without external DNS.
    if norm == "localhost" || norm.ends_with(".localhost") {
        return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    if let Ok(ip) = norm.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    resolve_socket_addr(&format!("{norm}:{port}")).await
}

async fn resolve_socket_addr(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Some(addr);
    }
    if let Some((host, port_s)) = trimmed.rsplit_once(':')
        && let Ok(port) = port_s.parse::<u16>()
    {
        let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm == "localhost" || norm.ends_with(".localhost") {
            return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        }
    }
    let lookup = tokio::time::timeout(
        Duration::from_millis(800),
        tokio::net::lookup_host(trimmed),
    )
    .await
    .ok()?
    .ok()?;
    let mut first_v6 = None;
    for addr in lookup {
        if addr.is_ipv4() {
            return Some(addr);
        }
        if first_v6.is_none() {
            first_v6 = Some(addr);
        }
    }
    first_v6
}

fn compute_score_compat(rtt_ms: f64, jitter_ms: f64, loss_pct: f64) -> f64 {
    #[cfg(feature = "vpn-client")]
    {
        compute_game_route_score(rtt_ms, jitter_ms, loss_pct)
    }
    #[cfg(not(feature = "vpn-client"))]
    {
        rtt_ms.max(0.0) + 2.5 * jitter_ms.max(0.0) + 400.0 * (loss_pct.clamp(0.0, 100.0) / 100.0)
    }
}

#[cfg(not(feature = "vpn-client"))]
fn is_bulk_cdn_host_fallback(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    const SUFFIXES: &[&str] = &[
        "steamcontent.com",
        "steamstatic.com",
        "dl.steam.clngaa.com",
        "download.epicgames.com",
        "epicgamescdn.com",
        "riotcdn.net",
        "dl.playstation.net",
    ];
    SUFFIXES
        .iter()
        .any(|s| norm == *s || norm.ends_with(&format!(".{s}")))
        || norm.contains("blzddist")
        || norm.contains("riotcdn")
        || norm.contains("steamcontent")
}

#[cfg(feature = "vpn-client")]
fn stun_mapping_wire(m: StunMappingBehavior) -> &'static str {
    match m {
        StunMappingBehavior::DirectOpen => "direct_open",
        StunMappingBehavior::EndpointIndependent => "endpoint_independent",
        StunMappingBehavior::AddressDependent => "address_dependent",
        StunMappingBehavior::AddressAndPortDependent => "address_and_port_dependent",
        StunMappingBehavior::Unknown => "unknown",
    }
}

#[cfg(feature = "vpn-client")]
fn stun_filtering_wire(f: StunFilteringBehavior) -> &'static str {
    match f {
        StunFilteringBehavior::EndpointIndependent => "endpoint_independent",
        StunFilteringBehavior::AddressDependent => "address_dependent",
        StunFilteringBehavior::AddressAndPortDependent => "address_and_port_dependent",
        StunFilteringBehavior::Unknown => "unknown",
    }
}

#[cfg(feature = "vpn-client")]
fn classify_stun_nat_display(rep: &StunNatReport) -> (GameNatType, String) {
    if !rep.rfc5780_supported {
        return (GameNatType::Unknown, "Unknown (No RFC 5780)".to_string());
    }
    if rep.is_full_cone_verified {
        return (GameNatType::FullCone, "NAT-A (Full-Cone)".to_string());
    }
    match (rep.mapping, rep.filtering) {
        (StunMappingBehavior::AddressAndPortDependent, _) => {
            (GameNatType::Symmetric, "NAT-D (Symmetric)".to_string())
        }
        (StunMappingBehavior::AddressDependent, _) => (
            GameNatType::PortRestricted,
            "NAT-C (Address-Dependent)".to_string(),
        ),
        (
            StunMappingBehavior::DirectOpen | StunMappingBehavior::EndpointIndependent,
            StunFilteringBehavior::AddressDependent,
        ) => (GameNatType::Restricted, "NAT-B (Restricted Cone)".to_string()),
        (
            StunMappingBehavior::DirectOpen | StunMappingBehavior::EndpointIndependent,
            StunFilteringBehavior::AddressAndPortDependent,
        ) => (
            GameNatType::PortRestricted,
            "NAT-C (Port-Restricted)".to_string(),
        ),
        _ => (GameNatType::Unknown, "Unknown".to_string()),
    }
}

fn round1(v: f64) -> f64 {
    if v.is_finite() {
        (v * 10.0).round() / 10.0
    } else {
        0.0
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Public helper checking whether a host matches Bulk CDN patch/download isolation rules.
pub fn is_bulk_cdn_download_domain(host: &str) -> bool {
    #[cfg(feature = "vpn-client")]
    {
        is_bulk_cdn_host(host)
    }
    #[cfg(not(feature = "vpn-client"))]
    {
        is_bulk_cdn_host_fallback(host)
    }
}

/// Pure-Rust public wrapper exposing `compute_game_route_score` cleanly to `game_boost.rs`.
pub fn compute_game_path_score(rtt_ms: f64, jitter_ms: f64, loss_pct: f64) -> f64 {
    compute_score_compat(rtt_ms, jitter_ms, loss_pct)
}

#[cfg(feature = "vpn-client")]
#[allow(dead_code)]
fn _assert_probe_report_used(_r: &UdpEchoProbeReport) {}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "vpn-client")]
    use meshharbor_vpn_core::game_fec::GAME_FEC_MAGIC;

    fn test_auth_ctx() -> GameSessionAuthContext {
        GameSessionAuthContext {
            user_token: [0x5Au8; 32],
            credential_revision: 3,
            device_id: "test-pc-01".into(),
        }
    }

    #[cfg(feature = "vpn-client")]
    fn make_test_flow_shared(
        key: FlowKey,
        upstream_sock: Arc<UdpSocket>,
        backup_upstream_sock: Option<Arc<UdpSocket>>,
    ) -> FlowShared {
        FlowShared {
            key,
            mapping_id: 1,
            upstream_sock: UpstreamUdpSender::Os(upstream_sock),
            backup_upstream_sock: StdMutex::new(backup_upstream_sock.map(UpstreamUdpSender::Os)),
            last_used_ms: AtomicU64::new(now_unix_ms()),
            expected_peers: StdMutex::new(Vec::new()),
            session_id: AtomicU64::new(0),
            negotiated_max_payload: AtomicU64::new(GAME_DEFAULT_SAFE_MAX_PAYLOAD as u64),
            accepted_features: AtomicU64::new(0),
            active_relay_addr: StdRwLock::new(None),
            registered_backup_addr: StdRwLock::new(None),
            handshake_lock: AsyncMutex::new(()),
            pending_accept: StdMutex::new(None),
            per_dst_fec: StdMutex::new(PerDestinationFecTable::new()),
        }
    }

    #[cfg(feature = "vpn-client")]
    fn decode_mhgs1_inline_mhg1(pkt: &[u8]) -> (u64, SocketAddr, &[u8]) {
        let frame = decode_game_udp_frame(pkt).expect("expected valid MHGS1 data frame");
        match frame.body {
            GameUdpFrameBody::InlineAddr { addr, mhg1 } => (frame.session_id, addr, mhg1),
            other => panic!("expected InlineAddr MHG1 frame, got {other:?}"),
        }
    }

    #[cfg(feature = "vpn-client")]
    async fn handle_mock_open_if_control(
        sock: &UdpSocket,
        pkt: &[u8],
        src: SocketAddr,
        next_sid: &mut u64,
        peer_sids: &mut HashMap<SocketAddr, u64>,
    ) -> bool {
        if pkt.len() >= 4 && pkt[0..4] == MHGS_CONTROL_MAGIC {
            if let Ok(msg) = GameControlMsg::decode(pkt) {
                match msg {
                    GameControlMsg::OpenGame(open) => {
                        let sid = *peer_sids.entry(src).or_insert_with(|| {
                            let s = *next_sid;
                            *next_sid += 1;
                            s
                        });
                        let acc = GameAcceptV1 {
                            status: 0,
                            session_id: sid,
                            relay_udp_port: sock.local_addr().unwrap().port(),
                            destination_id: 0,
                            max_payload: open.requested_max_payload,
                            idle_timeout_secs: 300,
                            accepted_features: open.requested_features,
                            public_bind_port: 40000,
                            message: String::new(),
                        };
                        let _ = sock
                            .send_to(&GameControlMsg::GameAccept(acc).encode().unwrap(), src)
                            .await;
                    }
                    GameControlMsg::SetDownlinkFec { .. }
                    | GameControlMsg::RegisterBackupPeer { .. }
                    | GameControlMsg::CloseSession { .. }
                    | GameControlMsg::RegisterDest { .. }
                    | GameControlMsg::RegisterDestAck { .. }
                    | GameControlMsg::DownlinkTelemetry { .. }
                    | GameControlMsg::GameAccept(_) => {}
                }
            }
            return true;
        }
        false
    }

    fn sample_nodes() -> (Vec<GameNodeDescriptor>, Vec<GameNodeDescriptor>) {
        let entries = vec![
            GameNodeDescriptor {
                id: "po0-gz".into(),
                name: "Guangzhou Entry".into(),
                region: "cn".into(),
                rtt_ms: Some(14.0),
                jitter_ms: Some(1.0),
                loss_pct: Some(0.0),
                score: Some(16.5),
                online: true,
                carrier_group: Some("ct".into()),
                udp_endpoint: None,
            },
            GameNodeDescriptor {
                id: "tencent-sh".into(),
                name: "Shanghai Entry".into(),
                region: "cn".into(),
                rtt_ms: Some(22.0),
                jitter_ms: Some(1.5),
                loss_pct: Some(0.0),
                score: Some(25.75),
                online: true,
                carrier_group: Some("cu".into()),
                udp_endpoint: None,
            },
        ];
        let exits = vec![
            GameNodeDescriptor {
                id: "jp-tokyo-01".into(),
                name: "Tokyo Exit 01".into(),
                region: "jp".into(),
                rtt_ms: Some(38.0),
                jitter_ms: Some(2.0),
                loss_pct: Some(0.0),
                score: Some(43.0),
                online: true,
                carrier_group: None,
                udp_endpoint: None,
            },
            GameNodeDescriptor {
                id: "hk-edge-01".into(),
                name: "HK Exit 01".into(),
                region: "hk".into(),
                rtt_ms: Some(18.0),
                jitter_ms: Some(1.0),
                loss_pct: Some(0.0),
                score: Some(20.5),
                online: true,
                carrier_group: None,
                udp_endpoint: None,
            },
        ];
        (entries, exits)
    }

    async fn socks5_udp_associate_client(
        info: &LoopbackAdapterInfo,
        client_port: u16,
    ) -> (TcpStream, SocketAddr) {
        let mut s = TcpStream::connect(info.socks5_tcp_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x02]);

        let mut auth = vec![0x01, info.username.len() as u8];
        auth.extend_from_slice(info.username.as_bytes());
        auth.push(info.password.len() as u8);
        auth.extend_from_slice(info.password.as_bytes());
        s.write_all(&auth).await.unwrap();
        let mut ares = [0u8; 2];
        s.read_exact(&mut ares).await.unwrap();
        assert_eq!(ares, [0x01, 0x00]);

        let mut req = vec![0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&client_port.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[0..4], [0x05, 0x00, 0x00, 0x01]);
        let ip = Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7]);
        let port = u16::from_be_bytes([rep[8], rep[9]]);
        (s, SocketAddr::new(IpAddr::V4(ip), port))
    }

    #[tokio::test]
    async fn standalone_without_vpn_lifecycle_and_coexistence_transition() {
        let rt = GameAccelRuntime::new_isolated();
        let (entries, exits) = sample_nodes();

        // 1. Daily Mihomo VPN is OFF (`vpn_running = false`), Game Accelerator ON!
        let cfg = GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: true,
            entry_mode: "auto".into(),
            dual_path_enabled: true,
            exit_region: "jp".into(),
            pin_during_match: true,
            fec_policy: "rs_parity".into(),
            rs_k: 4,
            rs_r: 2,
            ..Default::default()
        };
        let tel = rt
            .reconcile(cfg.clone(), false, &entries, &exits)
            .await
            .unwrap();
        assert_eq!(tel.engine_mode, "pure_rust_native");
        assert!(!tel.vpn_running);
        assert!(tel.local_udp_endpoint.is_some());
        assert!(tel.socks5_endpoint.is_some());
        assert_eq!(tel.active_primary_entry.as_deref(), Some("po0-gz"));
        assert_eq!(tel.active_backup_entry.as_deref(), Some("tencent-sh"));
        assert_eq!(tel.active_exit_node.as_deref(), Some("jp-tokyo-01"));
        // Not in an active match yet -> match_exit_pinned MUST be false (`P1-05`)!
        assert!(!tel.match_exit_pinned);
        assert_eq!(tel.fec_mode_active, "rs_parity(4,2)");

        // Active match traffic pins the exit; VPN turning ON transitions to coexistence preserving pin!
        rt.mark_match_activity(now_unix_ms());
        let udp_ep = tel.local_udp_endpoint.clone();
        let tel2 = rt
            .reconcile(cfg.clone(), true, &entries, &exits)
            .await
            .unwrap();
        assert_eq!(tel2.engine_mode, "coexist_with_mihomo");
        assert!(tel2.vpn_running);
        assert_eq!(tel2.local_udp_endpoint, udp_ep);
        assert_eq!(tel2.active_exit_node.as_deref(), Some("jp-tokyo-01"));
        assert!(tel2.match_exit_pinned);

        // Explicit manual exit override MUST take effect immediately even if match was pinned (`P1-05`)!
        let mut manual_cfg = cfg.clone();
        manual_cfg.exit_region = "hk".into();
        manual_cfg.exit_node_id = Some("hk-edge-01".into());
        let tel_manual = rt
            .reconcile(manual_cfg, true, &entries, &exits)
            .await
            .unwrap();
        assert_eq!(tel_manual.active_exit_node.as_deref(), Some("hk-edge-01"));
        assert!(!tel_manual.match_exit_pinned);

        // When all exits are offline, selector MUST NOT fall back to an unavailable configured ID (`P1-05`)!
        let offline_exits: Vec<GameNodeDescriptor> = exits
            .iter()
            .map(|e| GameNodeDescriptor {
                online: false,
                ..e.clone()
            })
            .collect();
        let tel_degraded = rt
            .reconcile(cfg.clone(), false, &entries, &offline_exits)
            .await
            .unwrap();
        assert_eq!(tel_degraded.active_exit_node, None);
        assert!(!tel_degraded.match_exit_pinned);

        // Permanent shutdown latches stopped = true so delayed reconcile NEVER restarts adapter (`P1-04`)!
        rt.shutdown().await;
        assert!(rt.is_shutdown());
        let after_shutdown = rt.reconcile(cfg, false, &entries, &exits).await.unwrap();
        assert_eq!(after_shutdown.engine_mode, "stopped");
        assert!(after_shutdown.local_udp_endpoint.is_none());
        assert!(after_shutdown.socks5_endpoint.is_none());
    }

    #[tokio::test]
    async fn authenticated_socks5_rsv_validation_session_tracking_and_frag_rejection() {
        let rt = GameAccelRuntime::new_isolated();
        let (entries, exits) = sample_nodes();
        let cfg = GameAccelRuntimeConfig {
            enabled: true,
            ..Default::default()
        };
        rt.reconcile(cfg, false, &entries, &exits).await.unwrap();
        let info = rt.adapter_info().await.expect("adapter running");

        // 1. Bad password must be rejected with 0x01
        let mut bad = TcpStream::connect(info.socks5_tcp_addr).await.unwrap();
        bad.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut m = [0u8; 2];
        bad.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x02]);
        let mut auth = vec![0x01, info.username.len() as u8];
        auth.extend_from_slice(info.username.as_bytes());
        auth.push(5);
        auth.extend_from_slice(b"wrong");
        bad.write_all(&auth).await.unwrap();
        let mut ares = [0u8; 2];
        bad.read_exact(&mut ares).await.unwrap();
        assert_eq!(ares, [0x01, 0x01]);

        // 2. Non-zero RSV byte in UDP ASSOCIATE MUST be rejected fail-closed (`P1-02`)!
        let mut bad_rsv = TcpStream::connect(info.socks5_tcp_addr).await.unwrap();
        bad_rsv.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        bad_rsv.read_exact(&mut m).await.unwrap();
        let mut auth_ok = vec![0x01, info.username.len() as u8];
        auth_ok.extend_from_slice(info.username.as_bytes());
        auth_ok.push(info.password.len() as u8);
        auth_ok.extend_from_slice(info.password.as_bytes());
        bad_rsv.write_all(&auth_ok).await.unwrap();
        bad_rsv.read_exact(&mut ares).await.unwrap();
        assert_eq!(ares, [0x01, 0x00]);
        bad_rsv
            .write_all(&[0x05, 0x03, 0x7F, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut rsv_rep = [0u8; 10];
        bad_rsv.read_exact(&mut rsv_rep).await.unwrap();
        assert_eq!(rsv_rep[1], 0x01, "non-zero RSV must return general failure");

        // 3. Valid credentials + UDP ASSOCIATE returns dedicated bound loopback UDP port and tracks session (`P0-01`, `P1-01`)
        let (_ok_tcp, relay_addr) = socks5_udp_associate_client(&info, 0).await;
        assert!(relay_addr.ip().is_loopback() && relay_addr.port() > 0);
        assert!(rt.active_socks5_session_count() >= 1);

        // 4. Fragmented SOCKS5 UDP datagram (FRAG != 0) must be rejected fail-closed!
        let frag_pkt = [0x00, 0x00, 0x01, 0x01, 127, 0, 0, 1, 0x10, 0x00, 0xAA];
        assert!(parse_socks5_udp_datagram(&frag_pkt).is_err());

        let clean_pkt = [0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x10, 0x00, 0xAA, 0xBB];
        let (dst, body) = parse_socks5_udp_datagram(&clean_pkt).unwrap();
        assert_eq!(dst, SocketAddr::from(([127, 0, 0, 1], 0x1000)));
        assert_eq!(body, &[0xAA, 0xBB]);

        // 5. Stopping cleanly aborts and reaps all tracked session tasks (`P1-01`).
        rt.stop().await;
        assert_eq!(rt.active_socks5_session_count(), 0);
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test]
    async fn live_end_to_end_socks5_udp_relay_rs_recovery_cdn_bypass_and_assoc_revocation() {
        let rt = GameAccelRuntime::new_isolated();
        rt.set_auth_context(Some(test_auth_ctx()));

        // Mock upstream MHGS1 + MHG1 game relay: speaks OpenGameV1 -> GameAcceptV1, decodes
        // InlineAddr MHG1 RS(4,2), drops 2 consecutive outbound/return shards to prove real FEC
        // recovery over the live SOCKS5 UDP relay loop (`P0-01`)!
        let mock_relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mock_relay_addr = mock_relay.local_addr().unwrap();
        let relay_sock = Arc::clone(&mock_relay);
        let relay_task = tokio::spawn(async move {
            let mut dec = GameFecDecoder::with_limits(256 * 1024, 250);
            let mut enc = GameFecEncoder::new(GameFecMode::RsParity { k: 4, r: 2 }).unwrap();
            let mut buf = [0u8; 4096];
            let mut recv_idx = 0usize;
            let mut return_idx = 0usize;
            let mut next_sid = 1001u64;
            let mut peer_sids = HashMap::new();
            while let Ok(Ok((n, src))) =
                tokio::time::timeout(Duration::from_secs(4), relay_sock.recv_from(&mut buf)).await
            {
                let pkt = &buf[..n];
                if handle_mock_open_if_control(&relay_sock, pkt, src, &mut next_sid, &mut peer_sids)
                    .await
                {
                    continue;
                }
                let (sid, dst, mhg1) = decode_mhgs1_inline_mhg1(pkt);
                assert_eq!(&mhg1[0..4], &GAME_FEC_MAGIC, "relay expects MHG1 frames");
                // Drop outbound shards 1 and 2 to verify RS(4,2) recovery at relay!
                let idx = recv_idx;
                recv_idx += 1;
                if idx == 1 || idx == 2 {
                    continue;
                }
                if let Ok(recovered) = dec.decode_packet_at(mhg1, now_unix_ms()) {
                    for p in recovered {
                        let mut reply_body = b"ack:".to_vec();
                        reply_body.extend_from_slice(&p.payload);
                        let out_frames = enc.encode_packet(&reply_body).unwrap();
                        // Drop return data shards 1 and 2 so live decoder recovers them via RS(4,2)!
                        for f in out_frames {
                            let r_idx = return_idx;
                            return_idx += 1;
                            if r_idx == 1 || r_idx == 2 {
                                continue;
                            }
                            let wire = encode_game_udp_inline(sid, dst, &f).unwrap();
                            let _ = relay_sock.send_to(&wire, src).await;
                        }
                    }
                }
            }
        });

        // Mock Bulk CDN endpoint: verifies raw non-MHG1 direct bypass (`0 FEC bytes`)!
        let mock_cdn = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mock_cdn_addr = mock_cdn.local_addr().unwrap();
        let cdn_sock = Arc::clone(&mock_cdn);
        let cdn_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok(Ok((n, src))) =
                tokio::time::timeout(Duration::from_secs(4), cdn_sock.recv_from(&mut buf)).await
            {
                let pkt = &buf[..n];
                assert_eq!(pkt, b"steam-patch-raw-chunk", "CDN traffic must NOT be wrapped in MHG1");
                let _ = cdn_sock.send_to(b"steam-patch-raw-ack", src).await;
            }
        });

        let (mut entries, exits) = sample_nodes();
        entries[0].udp_endpoint = Some(mock_relay_addr.to_string());
        let cfg = GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: true,
            entry_mode: "manual".into(),
            primary_entry_id: Some("po0-gz".into()),
            exit_region: "jp".into(),
            exit_node_id: Some("jp-tokyo-01".into()),
            pin_during_match: true,
            fec_policy: "rs_parity".into(),
            rs_k: 4,
            rs_r: 2,
            ..Default::default()
        };
        rt.reconcile(cfg, false, &entries, &exits).await.unwrap();
        let info = rt.adapter_info().await.expect("adapter running");

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_port = client_udp.local_addr().unwrap().port();
        let (tcp_ctrl, relay_udp_addr) = socks5_udp_associate_client(&info, client_port).await;

        // 1. Send 4 game UDP datagrams over live SOCKS5 UDP -> MHG1 RS(4,2) -> mock relay ->
        //    drop 2 consecutive return shards -> live ingest_inbound_mhg1 recovers all 4!
        let game_dst = SocketAddr::from(([127, 0, 0, 1], 27015));
        let sent_payloads = [
            b"tick-01".as_slice(),
            b"tick-02".as_slice(),
            b"tick-03".as_slice(),
            b"tick-04".as_slice(),
        ];
        for p in sent_payloads {
            let pkt = build_socks5_udp_datagram(game_dst, p);
            client_udp.send_to(&pkt, relay_udp_addr).await.unwrap();
        }

        let mut received_acks = Vec::new();
        let mut rbuf = [0u8; 2048];
        for _ in 0..4 {
            let (n, _) = tokio::time::timeout(Duration::from_secs(3), client_udp.recv_from(&mut rbuf))
                .await
                .expect("client must receive recovered game UDP reply")
                .unwrap();
            let (src, body) = parse_socks5_udp_datagram(&rbuf[..n]).unwrap();
            assert_eq!(src, game_dst);
            received_acks.push(body.to_vec());
        }
        for p in sent_payloads {
            let mut expect = b"ack:".to_vec();
            expect.extend_from_slice(p);
            assert!(
                received_acks.contains(&expect),
                "missing recovered live SOCKS5 reply {:?}",
                String::from_utf8_lossy(&expect)
            );
        }

        // 2. Send Bulk CDN domain datagram (`steamcontent.localhost:<mock_cdn_port>`) over live SOCKS5 UDP
        let cdn_pkt = build_socks5_udp_domain_datagram(
            "steamcontent.localhost",
            mock_cdn_addr.port(),
            b"steam-patch-raw-chunk",
        )
        .unwrap();
        client_udp.send_to(&cdn_pkt, relay_udp_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), client_udp.recv_from(&mut rbuf))
            .await
            .expect("client must receive direct CDN bypass reply")
            .unwrap();
        let (cdn_src, cdn_body) = parse_socks5_udp_datagram(&rbuf[..n]).unwrap();
        assert_eq!(cdn_src, mock_cdn_addr);
        assert_eq!(cdn_body, b"steam-patch-raw-ack");

        let tel = rt.telemetry_snapshot();
        assert!(tel.fec_recovered_packets >= 2, "live inbound RS recovery must be recorded");
        assert_eq!(tel.bulk_cdn_bypassed_packets, 1);
        assert!(tel.match_exit_pinned, "live game traffic must activate match pinning");

        // 3. Close TCP control socket -> UDP association is immediately revoked (`P1-02`)!
        drop(tcp_ctrl);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let orphan_pkt = build_socks5_udp_datagram(game_dst, b"after-close-must-drop");
        client_udp.send_to(&orphan_pkt, relay_udp_addr).await.unwrap();
        let after_close =
            tokio::time::timeout(Duration::from_millis(150), client_udp.recv_from(&mut rbuf)).await;
        assert!(
            after_close.is_err(),
            "UDP datagrams after TCP UDP ASSOCIATE close MUST be dropped"
        );

        relay_task.abort();
        cdn_task.abort();
        rt.stop().await;
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test]
    async fn staggered_burst_drains_live_to_real_target_and_budget_exhaustion_recovers() {
        let rt = GameAccelRuntime::new_isolated();
        rt.set_auth_context(Some(test_auth_ctx()));
        let sink = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sink_addr = sink.local_addr().unwrap();

        let (mut entries, exits) = sample_nodes();
        entries[0].udp_endpoint = Some(sink_addr.to_string());
        let cfg = GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: true,
            entry_mode: "manual".into(),
            primary_entry_id: Some("po0-gz".into()),
            exit_region: "jp".into(),
            fec_policy: "staggered_burst".into(),
            stagger_ms: 4,
            ..Default::default()
        };
        rt.reconcile(cfg, false, &entries, &exits).await.unwrap();
        let info = rt.adapter_info().await.expect("adapter running");
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_tcp, relay_udp) =
            socks5_udp_associate_client(&info, client_udp.local_addr().unwrap().port()).await;

        let game_dst = SocketAddr::from(([127, 0, 0, 1], 27015));
        let pkt = build_socks5_udp_datagram(game_dst, b"stagger-test-frame");
        client_udp.send_to(&pkt, relay_udp).await.unwrap();

        // Sink answers MHGS1 OpenGameV1 -> MUST receive BOTH primary frame AND delayed staggered
        // InlineAddr MHG1 replica within 300ms (`P1-06`)!
        let mut received = 0usize;
        let mut buf = [0u8; 2048];
        let mut next_sid = 2001u64;
        let mut peer_sids = HashMap::new();
        while received < 2 {
            let (n, src) = tokio::time::timeout(Duration::from_millis(1500), sink.recv_from(&mut buf))
                .await
                .expect("staggered burst replica must drain via real timer")
                .unwrap();
            if handle_mock_open_if_control(&sink, &buf[..n], src, &mut next_sid, &mut peer_sids)
                .await
            {
                continue;
            }
            let (_sid, dst, mhg1) = decode_mhgs1_inline_mhg1(&buf[..n]);
            assert_eq!(dst, game_dst);
            assert_eq!(&mhg1[..4], &GAME_FEC_MAGIC);
            received += 1;
        }
        assert_eq!(received, 2);
        assert!(rt.staggered_sent_count() >= 1);

        // Verify budget exhaustion throttles FEC and recovers automatically after cooldown windows (`P1-06`)!
        let rt_budget = GameAccelRuntime::new_isolated();
        let rs_cfg = GameAccelRuntimeConfig {
            enabled: true,
            fec_policy: "rs_parity".into(),
            rs_k: 4,
            rs_r: 2,
            ..Default::default()
        };
        rt_budget.reconcile(rs_cfg, false, &entries, &exits).await.unwrap();
        // Flood > 2x 256 KiB/s within 1 second to trip RedundancyBudgetGuard.
        let big = vec![0xABu8; 1200];
        for i in 0..500u64 {
            let _ = rt_budget
                .process_outbound_packet(Some("game.example.net"), true, true, &big, 10_000 + i)
                .unwrap();
        }
        assert_eq!(
            rt_budget.telemetry_snapshot().fec_mode_active,
            "off(budget_throttled)"
        );
        // Advance 6 quiet 1-second windows (under half budget) -> MUST recover back to `rs_parity(4,2)`!
        for w in 1..=7u64 {
            let _ = rt_budget
                .process_outbound_packet(
                    Some("game.example.net"),
                    true,
                    true,
                    b"small-tick",
                    10_000 + w * 1_100,
                )
                .unwrap();
        }
        assert_eq!(rt_budget.telemetry_snapshot().fec_mode_active, "rs_parity(4,2)");

        rt_budget.stop().await;
        rt.stop().await;
    }

    #[tokio::test]
    async fn bulk_cdn_isolation_produces_zero_fec_bytes_and_increments_counter() {
        let rt = GameAccelRuntime::new_isolated();
        let (entries, exits) = sample_nodes();
        let cfg = GameAccelRuntimeConfig {
            enabled: true,
            fec_policy: "rs_parity".into(),
            rs_k: 4,
            rs_r: 2,
            ..Default::default()
        };
        rt.reconcile(cfg, false, &entries, &exits).await.unwrap();

        for cdn_host in [
            "cache1-hkg1.steamcontent.com",
            "dl.steam.clngaa.com",
            "download.epicgames.com",
            "blzddist1-a.akamaihd.net",
            "valorant.secure.dyn.riotcdn.net",
        ] {
            let out = rt
                .process_outbound_packet(Some(cdn_host), true, true, b"patch-chunk", 100)
                .unwrap();
            assert_eq!(
                out,
                OutboundGameDispatch::BulkCdnBypass(b"patch-chunk".to_vec()),
                "CDN host {cdn_host} must bypass game FEC with 0 FEC bytes"
            );
        }
        let tel = rt.telemetry_snapshot();
        assert_eq!(tel.bulk_cdn_bypassed_packets, 5);
        assert_eq!(tel.fec_recovered_packets, 0);
        rt.stop().await;
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test]
    async fn rs_4_2_recovers_two_consecutive_burst_losses_and_updates_telemetry() {
        let rt = GameAccelRuntime::new_isolated();
        let (entries, exits) = sample_nodes();
        let cfg = GameAccelRuntimeConfig {
            enabled: true,
            fec_policy: "rs_parity".into(),
            rs_k: 4,
            rs_r: 2,
            ..Default::default()
        };
        rt.reconcile(cfg, false, &entries, &exits).await.unwrap();

        let payloads: [&[u8]; 4] = [
            b"match-tick-0001",
            b"match-tick-0002-lost",
            b"match-tick-0003-lost",
            b"match-tick-0004",
        ];
        let mut wire_frames = Vec::new();
        for (i, p) in payloads.iter().enumerate() {
            let disp = rt
                .process_outbound_packet(
                    Some("game.tokyo.valve.net"),
                    true,
                    true,
                    p,
                    1000 + i as u64,
                )
                .unwrap();
            match disp {
                OutboundGameDispatch::FecProtected { primary_frames, .. } => {
                    wire_frames.extend(primary_frames);
                }
                other => panic!("expected FecProtected, got {other:?}"),
            }
        }
        assert_eq!(wire_frames.len(), 6);

        let mut delivered = Vec::new();
        for (idx, frame) in wire_frames.iter().enumerate() {
            if idx == 1 || idx == 2 {
                continue;
            }
            delivered.extend(rt.ingest_inbound_mhg1(frame, 1010 + idx as u64).unwrap());
        }
        assert_eq!(delivered.len(), 4);
        for expected in payloads {
            assert!(
                delivered.iter().any(|d| d.as_slice() == expected),
                "missing recovered payload {:?}",
                String::from_utf8_lossy(expected)
            );
        }

        let tel = rt.telemetry_snapshot();
        assert_eq!(tel.fec_recovered_packets, 2);
        assert!(tel.raw_loss_pct >= 49.0, "raw loss should reflect 2/4 = 50%");
        assert_eq!(tel.effective_loss_pct, 0.0, "post-FEC loss must be 0%");
        assert_eq!(tel.fec_recovery_rate_pct, 100.0);
        rt.stop().await;
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test]
    async fn real_loopback_udp_echo_mock_rfc5780_stun_and_truthful_failure_clearing() {
        use meshharbor_vpn_core::game_session::{
            STUN_BINDING_REQUEST, build_stun_binding_response,
        };

        let rt = GameAccelRuntime::new_isolated();
        let (entries, exits) = sample_nodes();
        let cfg = GameAccelRuntimeConfig {
            enabled: true,
            ..Default::default()
        };
        let init = rt.reconcile(cfg, false, &entries, &exits).await.unwrap();
        let echo_target: SocketAddr = init.local_udp_endpoint.unwrap().parse().unwrap();

        let s_p1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let s_p2 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let p2_port = s_p2.local_addr().unwrap().port();
        let p1_port = s_p1.local_addr().unwrap().port();
        let s_a1 = Arc::new(
            UdpSocket::bind(SocketAddr::from(([127, 0, 0, 2], p1_port)))
                .await
                .unwrap(),
        );
        let s_a2 = Arc::new(
            UdpSocket::bind(SocketAddr::from(([127, 0, 0, 2], p2_port)))
                .await
                .unwrap(),
        );
        let primary_addr = s_p1.local_addr().unwrap();
        let other_addr = s_a2.local_addr().unwrap();
        let fake_public = SocketAddr::from(([198, 51, 100, 42], 51234));

        let sp1 = Arc::clone(&s_p1);
        let sp2 = Arc::clone(&s_p2);
        let sa2 = Arc::clone(&s_a2);
        let t1 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..8 {
                let Ok(Ok((n, src))) =
                    tokio::time::timeout(Duration::from_secs(2), sp1.recv_from(&mut buf)).await
                else {
                    break;
                };
                if n < 20 || u16::from_be_bytes([buf[0], buf[1]]) != STUN_BINDING_REQUEST {
                    continue;
                }
                let mut txn = [0u8; 12];
                txn.copy_from_slice(&buf[8..20]);
                let mut change_ip = false;
                let mut change_port = false;
                if n >= 28 && u16::from_be_bytes([buf[20], buf[21]]) == 0x0003 {
                    let flags = u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]);
                    change_ip = (flags & 0x04) != 0;
                    change_port = (flags & 0x02) != 0;
                }
                if change_ip && change_port {
                    let resp = build_stun_binding_response(
                        txn,
                        fake_public,
                        Some(other_addr),
                        Some(other_addr),
                    );
                    let _ = sa2.send_to(&resp, src).await;
                } else if change_port {
                    let origin = sp2.local_addr().unwrap();
                    let resp = build_stun_binding_response(
                        txn,
                        fake_public,
                        Some(origin),
                        Some(other_addr),
                    );
                    let _ = sp2.send_to(&resp, src).await;
                } else {
                    let resp = build_stun_binding_response(
                        txn,
                        fake_public,
                        Some(primary_addr),
                        Some(other_addr),
                    );
                    let _ = sp1.send_to(&resp, src).await;
                }
            }
        });
        let sa1 = Arc::clone(&s_a1);
        let t2 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok(Ok((n, src))) =
                tokio::time::timeout(Duration::from_secs(2), sa1.recv_from(&mut buf)).await
                && n >= 20
            {
                let mut txn = [0u8; 12];
                txn.copy_from_slice(&buf[8..20]);
                let resp = build_stun_binding_response(
                    txn,
                    fake_public,
                    Some(sa1.local_addr().unwrap()),
                    Some(other_addr),
                );
                let _ = sa1.send_to(&resp, src).await;
            }
        });

        let outcome = rt
            .run_real_probe(
                GameProbeRequest {
                    udp_target: Some(echo_target.to_string()),
                    direct_udp_target: Some(echo_target.to_string()),
                    stun_server: Some(primary_addr.to_string()),
                    probe_count: Some(10),
                    timeout_ms: Some(300),
                    skip_default_stun: true,
                },
                None,
            )
            .await;

        t1.abort();
        t2.abort();

        assert!(outcome.ok);
        assert!(outcome.udp_echo_measured);
        assert!(outcome.stun_measured);
        assert!(outcome.telemetry.rtt_ms.is_some());
        assert!(outcome.telemetry.jitter_ms.is_some());
        assert!(outcome.telemetry.game_score.is_some());
        assert_eq!(outcome.telemetry.raw_loss_pct, 0.0);
        assert_eq!(outcome.telemetry.nat_type, GameNatType::FullCone);
        assert_eq!(outcome.telemetry.nat_mapping, "endpoint_independent");
        assert_eq!(outcome.telemetry.nat_filtering, "endpoint_independent");
        assert_eq!(outcome.telemetry.nat_label, "NAT-A (Full-Cone)");

        // Subsequent failed probe (no target, STUN skipped) MUST clear stale RTT, jitter, AND stale NAT (`P1-07`)!
        let failed = rt
            .run_real_probe(
                GameProbeRequest {
                    udp_target: None,
                    direct_udp_target: None,
                    stun_server: None,
                    probe_count: Some(2),
                    timeout_ms: Some(100),
                    skip_default_stun: true,
                },
                None,
            )
            .await;
        assert!(!failed.ok);
        assert!(!failed.udp_echo_measured);
        assert!(!failed.stun_measured);
        assert_eq!(failed.telemetry.rtt_ms, None);
        assert_eq!(failed.telemetry.jitter_ms, None);
        assert_eq!(failed.telemetry.probed_at_ms, None);
        assert_eq!(failed.telemetry.nat_type, GameNatType::Unknown);
        assert_eq!(failed.telemetry.nat_mapping, "unknown");
        assert_eq!(failed.telemetry.nat_filtering, "unknown");

        rt.stop().await;
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test]
    async fn concurrent_flows_shared_relay_dual_path_and_independent_revocation() {
        use meshharbor_vpn_core::game_fec::GameFecHeader;

        let rt = GameAccelRuntime::new_isolated();
        rt.set_auth_context(Some(test_auth_ctx()));

        // Shared primary MHGS1 + MHG1 relay supporting multiple simultaneous client flows keyed
        // by per-flow ephemeral upstream SocketAddr (`P0-01`).
        let primary_relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let primary_relay_addr = primary_relay.local_addr().unwrap();
        let primary_seen_count = Arc::new(AtomicUsize::new(0));
        let p_sock = Arc::clone(&primary_relay);
        let p_cnt = Arc::clone(&primary_seen_count);
        let primary_task = tokio::spawn(async move {
            let mut per_peer: HashMap<SocketAddr, (GameFecDecoder, GameFecEncoder)> = HashMap::new();
            let mut buf = [0u8; 4096];
            let mut next_sid = 3001u64;
            let mut peer_sids = HashMap::new();
            while let Ok(Ok((n, src))) =
                tokio::time::timeout(Duration::from_secs(6), p_sock.recv_from(&mut buf)).await
            {
                let pkt = &buf[..n];
                if handle_mock_open_if_control(&p_sock, pkt, src, &mut next_sid, &mut peer_sids)
                    .await
                {
                    continue;
                }
                let (sid, dst, mhg1) = decode_mhgs1_inline_mhg1(pkt);
                assert_eq!(&mhg1[0..4], &GAME_FEC_MAGIC);
                p_cnt.fetch_add(1, Ordering::Relaxed);
                let (dec, enc) = per_peer.entry(src).or_insert_with(|| {
                    (
                        GameFecDecoder::with_limits(256 * 1024, 250),
                        GameFecEncoder::new(GameFecMode::Off).unwrap(),
                    )
                });
                if let Ok(decoded) = dec.decode_packet_at(mhg1, now_unix_ms()) {
                    for p in decoded {
                        let mut body = b"pri:".to_vec();
                        body.extend_from_slice(&p.payload);
                        for f in enc.encode_packet(&body).unwrap() {
                            let wire = encode_game_udp_inline(sid, dst, &f).unwrap();
                            let _ = p_sock.send_to(&wire, src).await;
                        }
                    }
                }
            }
        });

        let (mut entries, exits) = sample_nodes();
        entries[0].udp_endpoint = Some(primary_relay_addr.to_string());
        entries[1].udp_endpoint = None; // Backup UDP unresolvable initially!

        // (a) TWO simultaneous independent SOCKS5 UDP clients sharing the SAME primary relay!
        let rs_cfg = GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: true,
            entry_mode: "manual".into(),
            primary_entry_id: Some("po0-gz".into()),
            backup_entry_id: Some("tencent-sh".into()),
            dual_path_enabled: true,
            exit_region: "jp".into(),
            exit_node_id: Some("jp-tokyo-01".into()),
            fec_policy: "rs_parity".into(),
            rs_k: 2,
            rs_r: 1,
            ..Default::default()
        };
        rt.reconcile(rs_cfg, false, &entries, &exits).await.unwrap();
        let info = rt.adapter_info().await.expect("adapter running");

        let client_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tcp_a, relay_udp_a) =
            socks5_udp_associate_client(&info, client_a.local_addr().unwrap().port()).await;
        let (_tcp_b, relay_udp_b) =
            socks5_udp_associate_client(&info, client_b.local_addr().unwrap().port()).await;

        let dst_a = SocketAddr::from(([127, 0, 0, 1], 27015));
        let dst_b = SocketAddr::from(([127, 0, 0, 1], 27016));

        // Interleave sends from Client A and Client B simultaneously through the SAME primary relay!
        for i in 0..4u8 {
            let pa = format!("flowA-{i}");
            let pb = format!("flowB-{i}");
            client_a
                .send_to(&build_socks5_udp_datagram(dst_a, pa.as_bytes()), relay_udp_a)
                .await
                .unwrap();
            client_b
                .send_to(&build_socks5_udp_datagram(dst_b, pb.as_bytes()), relay_udp_b)
                .await
                .unwrap();
        }

        let mut replies_a = Vec::new();
        let mut replies_b = Vec::new();
        let mut rbuf = [0u8; 2048];
        for _ in 0..4 {
            let (na, _) = tokio::time::timeout(Duration::from_secs(3), client_a.recv_from(&mut rbuf))
                .await
                .expect("client A must receive its own replies")
                .unwrap();
            let (src_a, body_a) = parse_socks5_udp_datagram(&rbuf[..na]).unwrap();
            assert_eq!(src_a, dst_a, "client A reply must preserve dst_a");
            replies_a.push(String::from_utf8_lossy(body_a).to_string());

            let (nb, _) = tokio::time::timeout(Duration::from_secs(3), client_b.recv_from(&mut rbuf))
                .await
                .expect("client B must receive its own replies")
                .unwrap();
            let (src_b, body_b) = parse_socks5_udp_datagram(&rbuf[..nb]).unwrap();
            assert_eq!(src_b, dst_b, "client B reply must preserve dst_b");
            replies_b.push(String::from_utf8_lossy(body_b).to_string());
        }
        for i in 0..4u8 {
            assert!(replies_a.contains(&format!("pri:flowA-{i}")));
            assert!(replies_b.contains(&format!("pri:flowB-{i}")));
        }
        assert!(replies_a.iter().all(|r| !r.contains("flowB")));
        assert!(replies_b.iter().all(|r| !r.contains("flowA")));

        // (c) Closing Client A's TCP association immediately stops Client A while Client B continues!
        drop(tcp_a);
        tokio::time::sleep(Duration::from_millis(50)).await;
        client_a
            .send_to(&build_socks5_udp_datagram(dst_a, b"flowA-dead"), relay_udp_a)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), client_a.recv_from(&mut rbuf))
                .await
                .is_err(),
            "Client A must stop receiving replies immediately after TCP EOF"
        );
        client_b
            .send_to(&build_socks5_udp_datagram(dst_b, b"flowB-still-alive"), relay_udp_b)
            .await
            .unwrap();
        let (nb, _) = tokio::time::timeout(Duration::from_secs(2), client_b.recv_from(&mut rbuf))
            .await
            .expect("Client B must keep working after Client A closes")
            .unwrap();
        let (src_b, body_b) = parse_socks5_udp_datagram(&rbuf[..nb]).unwrap();
        assert_eq!(src_b, dst_b);
        assert_eq!(body_b, b"pri:flowB-still-alive");

        primary_task.abort();
        rt.stop().await;

        // (b) Dual-Path Race: unresolvable backup UDP MUST NOT duplicate onto primary, and distinct
        //     backup UDP sends idx=0 ONLY to primary and idx=1 ONLY to distinct backup (after
        //     RegisterBackupPeer, NEVER a second OpenGameV1!).
        let rt_dp = GameAccelRuntime::new_isolated();
        rt_dp.set_auth_context(Some(test_auth_ctx()));
        let pri_sink = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let bak_sink = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let pri_addr = pri_sink.local_addr().unwrap();
        let bak_addr = bak_sink.local_addr().unwrap();

        let (mut entries_no_bak, exits_dp) = sample_nodes();
        entries_no_bak[0].udp_endpoint = Some(pri_addr.to_string());
        entries_no_bak[1].udp_endpoint = None; // Unresolvable backup endpoint!
        let dp_cfg = GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: true,
            entry_mode: "manual".into(),
            primary_entry_id: Some("po0-gz".into()),
            backup_entry_id: Some("tencent-sh".into()),
            dual_path_enabled: true,
            exit_region: "jp".into(),
            exit_node_id: Some("jp-tokyo-01".into()),
            fec_policy: "dual_path_race".into(),
            ..Default::default()
        };
        let tel_no_bak = rt_dp
            .reconcile(dp_cfg.clone(), false, &entries_no_bak, &exits_dp)
            .await
            .unwrap();
        assert_ne!(
            tel_no_bak.fec_mode_active, "dual_path_race",
            "unresolvable backup UDP must NOT enable dual_path_race"
        );
        let disp_no_bak = rt_dp
            .process_outbound_packet(Some("game.example.net"), true, true, b"no-bak", 1000)
            .unwrap();
        match disp_no_bak {
            OutboundGameDispatch::FecProtected {
                primary_frames,
                backup_frames,
                ..
            } => {
                assert_eq!(primary_frames.len(), 1);
                assert!(
                    backup_frames.is_empty(),
                    "zero backup frames may duplicate onto primary when backup UDP is unresolved"
                );
            }
            other => panic!("unexpected dispatch {other:?}"),
        }

        // Now resolve distinct backup endpoint -> genuine Dual-Path Race!
        entries_no_bak[1].udp_endpoint = Some(bak_addr.to_string());
        let tel_dual = rt_dp
            .reconcile(dp_cfg, false, &entries_no_bak, &exits_dp)
            .await
            .unwrap();
        assert_eq!(tel_dual.fec_mode_active, "dual_path_race");
        let info_dp = rt_dp.adapter_info().await.unwrap();
        let dp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_dp_tcp, dp_relay) =
            socks5_udp_associate_client(&info_dp, dp_client.local_addr().unwrap().port()).await;
        let dp_dst = SocketAddr::from(([127, 0, 0, 1], 28000));
        dp_client
            .send_to(&build_socks5_udp_datagram(dp_dst, b"dual-race-pkt"), dp_relay)
            .await
            .unwrap();

        let mut pbuf = [0u8; 2048];
        let mut bbuf = [0u8; 2048];
        let mut dp_next_sid = 4001u64;
        let mut dp_peer_sids = HashMap::new();
        let (p_sid, p_dst, p_mhg1_bytes, psrc) = loop {
            let (pn, psrc) = tokio::time::timeout(Duration::from_secs(2), pri_sink.recv_from(&mut pbuf))
                .await
                .expect("primary relay must receive OpenGameV1 and primary frame")
                .unwrap();
            if handle_mock_open_if_control(&pri_sink, &pbuf[..pn], psrc, &mut dp_next_sid, &mut dp_peer_sids)
                .await
            {
                continue;
            }
            let (sid, dst, mhg1) = decode_mhgs1_inline_mhg1(&pbuf[..pn]);
            break (sid, dst, mhg1.to_vec(), psrc);
        };
        let mut saw_backup_attach = false;
        let (b_sid, b_dst, b_mhg1_bytes, bsrc) = loop {
            let (bn, bsrc) = tokio::time::timeout(Duration::from_secs(2), bak_sink.recv_from(&mut bbuf))
                .await
                .expect("distinct backup relay must receive backup-attach OpenGameV1 and backup frame")
                .unwrap();
            if bn >= 4 && bbuf[..4] == MHGS_CONTROL_MAGIC {
                match GameControlMsg::decode(&bbuf[..bn]).unwrap() {
                    GameControlMsg::OpenGame(req) => {
                        assert_ne!(
                            req.requested_features & GAME_FEAT_BACKUP_ATTACH,
                            0,
                            "distinct backup leg MUST set GAME_FEAT_BACKUP_ATTACH so it never migrates primary"
                        );
                        let acc = GameControlMsg::GameAccept(GameAcceptV1 {
                            status: 0,
                            session_id: p_sid,
                            relay_udp_port: bak_addr.port(),
                            destination_id: 0,
                            max_payload: req.requested_max_payload,
                            idle_timeout_secs: 60,
                            accepted_features: req.requested_features & !GAME_FEAT_BACKUP_ATTACH,
                            public_bind_port: 44444,
                            message: String::new(),
                        });
                        let _ = bak_sink.send_to(&acc.encode().unwrap(), bsrc).await;
                        saw_backup_attach = true;
                        continue;
                    }
                    other => panic!("distinct backup leg must send backup-attach OpenGameV1, got {other:?}"),
                }
            }
            let (sid, dst, mhg1) = decode_mhgs1_inline_mhg1(&bbuf[..bn]);
            break (sid, dst, mhg1.to_vec(), bsrc);
        };
        assert!(
            saw_backup_attach,
            "distinct backup leg must complete GAME_FEAT_BACKUP_ATTACH handshake before sending backup frames"
        );
        assert_eq!(p_sid, b_sid);
        assert_eq!(p_dst, dp_dst);
        assert_eq!(b_dst, dp_dst);
        let (phdr, ppay) = GameFecHeader::decode(&p_mhg1_bytes).unwrap();
        let (bhdr, bpay) = GameFecHeader::decode(&b_mhg1_bytes).unwrap();
        assert_eq!(phdr.idx, 0, "primary relay receives idx=0 frame only");
        assert_eq!(bhdr.idx, 1, "backup relay receives idx=1 frame only");
        assert_eq!(ppay, b"dual-race-pkt");
        assert_eq!(bpay, b"dual-race-pkt");
        assert_ne!(
            psrc, bsrc,
            "backup leg must use a dedicated companion socket distinct from primary socket"
        );
        // Verify primary did NOT receive a duplicate second copy!
        assert!(
            tokio::time::timeout(Duration::from_millis(80), pri_sink.recv_from(&mut pbuf))
                .await
                .is_err(),
            "primary relay must NOT receive backup duplicate frame"
        );

        rt_dp.stop().await;
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test]
    async fn staggered_burst_purged_immediately_on_tcp_eof() {
        let rt = GameAccelRuntime::new_isolated();
        rt.set_auth_context(Some(test_auth_ctx()));
        let sink = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sink_addr = sink.local_addr().unwrap();

        let (mut entries, exits) = sample_nodes();
        entries[0].udp_endpoint = Some(sink_addr.to_string());
        let cfg = GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: true,
            entry_mode: "manual".into(),
            primary_entry_id: Some("po0-gz".into()),
            exit_region: "jp".into(),
            fec_policy: "staggered_burst".into(),
            stagger_ms: 50,
            ..Default::default()
        };
        rt.reconcile(cfg, false, &entries, &exits).await.unwrap();

        // 1. Deterministic clock-independent proof: dropping `AssociationGuard` (exact RAII path
        //    invoked on SOCKS5 TCP EOF) immediately purges all queued staggered packets for that
        //    association so draining after the stagger deadline transmits ZERO packets (`P1-02`)!
        let guard_a = rt
            .core
            .register_association(IpAddr::V4(Ipv4Addr::LOCALHOST), 41001);
        let guard_b = rt
            .core
            .register_association(IpAddr::V4(Ipv4Addr::LOCALHOST), 41002);
        let aid_a = guard_a.assoc_id;
        let aid_b = guard_b.assoc_id;
        let t0 = now_unix_ms();

        let disp_a = rt
            .core
            .process_outbound_packet_with_target(
                Some("game.example.net"),
                Some(sink_addr),
                true,
                true,
                b"assoc-a-stagger",
                t0,
                Some(sink_addr),
                Some(aid_a),
                None,
            )
            .unwrap();
        let disp_b = rt
            .core
            .process_outbound_packet_with_target(
                Some("game.example.net"),
                Some(sink_addr),
                true,
                true,
                b"assoc-b-stagger",
                t0,
                Some(sink_addr),
                Some(aid_b),
                None,
            )
            .unwrap();
        assert!(matches!(
            disp_a,
            OutboundGameDispatch::FecProtected {
                staggered_queued: 1,
                ..
            }
        ));
        assert!(matches!(
            disp_b,
            OutboundGameDispatch::FecProtected {
                staggered_queued: 1,
                ..
            }
        ));
        assert_eq!(rt.pending_staggered_count(), 2);

        // Drop Association A (TCP EOF) -> A's queued staggered copy is purged immediately while B stays!
        drop(guard_a);
        assert!(!rt.core.is_association_alive(aid_a));
        assert!(rt.core.is_association_alive(aid_b));
        assert_eq!(rt.pending_staggered_count(), 1);
        let (due, _) = rt.core.drain_staggered_due_entries(t0 + 60);
        assert_eq!(due.len(), 1, "only live Association B's staggered packet may drain");
        assert_eq!(due[0].assoc_id, Some(aid_b));
        drop(guard_b);

        // 2. Live E2E SOCKS5 TCP EOF test: close TCP control socket immediately after receiving
        //    the primary frame (before the 50ms stagger timer fires) and assert the staggered
        //    replica is NEVER transmitted.
        let info = rt.adapter_info().await.unwrap();
        let mut e2e_verified = false;
        let mut buf = [0u8; 2048];
        let mut next_sid = 5001u64;
        let mut peer_sids = HashMap::new();
        let game_dst = SocketAddr::from(([127, 0, 0, 1], 27015));
        for _ in 0..3 {
            let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (tcp_ctrl, relay_udp) =
                socks5_udp_associate_client(&info, client_udp.local_addr().unwrap().port()).await;
            let sent_before = rt.staggered_sent_count();

            let mut send_t = std::time::Instant::now();
            client_udp
                .send_to(
                    &build_socks5_udp_datagram(game_dst, b"stagger-revoke-me"),
                    relay_udp,
                )
                .await
                .unwrap();

            loop {
                let (n, src) = tokio::time::timeout(Duration::from_millis(400), sink.recv_from(&mut buf))
                    .await
                    .expect("primary frame must arrive immediately")
                    .unwrap();
                if handle_mock_open_if_control(&sink, &buf[..n], src, &mut next_sid, &mut peer_sids)
                    .await
                {
                    // Stagger countdown starts only AFTER GameAcceptV1 opens the session and the
                    // primary data frame is encoded/queued; exclude handshake RTT from elapsed!
                    send_t = std::time::Instant::now();
                    continue;
                }
                let (_sid, dst, mhg1) = decode_mhgs1_inline_mhg1(&buf[..n]);
                assert_eq!(dst, game_dst);
                assert_eq!(&mhg1[..4], &GAME_FEC_MAGIC);
                break;
            }

            // Close TCP association BEFORE the 50ms stagger timer fires (`P1-02`)!
            drop(tcp_ctrl);
            if send_t.elapsed() < Duration::from_millis(35) {
                // Note: TCP EOF may send a best-effort MHGS1 CloseSession control packet; ensure
                // ZERO data (staggered) frames arrive!
                let deadline = tokio::time::Instant::now() + Duration::from_millis(120);
                while let Ok(Ok((n, _))) = tokio::time::timeout_at(deadline, sink.recv_from(&mut buf)).await {
                    if n >= 4 && buf[..4] == MHGS_CONTROL_MAGIC {
                        continue;
                    }
                    panic!("queued staggered burst copy MUST be dropped on TCP EOF and never transmitted");
                }
                assert_eq!(rt.pending_staggered_count(), 0);
                assert_eq!(rt.staggered_sent_count(), sent_before);
                e2e_verified = true;
                break;
            }
            // Drain any stale packet if the OS preempted this thread >30ms before retrying.
            let _ = tokio::time::timeout(Duration::from_millis(80), sink.recv_from(&mut buf)).await;
        }
        assert!(e2e_verified, "live E2E staggered TCP-EOF revocation check must run");

        rt.stop().await;
    }

    #[tokio::test]
    async fn partial_topology_never_fabricates_unverified_routes_or_false_pinning() {
        let rt = GameAccelRuntime::new_isolated();
        let (entries, mut exits) = sample_nodes();
        let cfg = GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: true,
            entry_mode: "manual".into(),
            primary_entry_id: Some("configured-unverified-entry".into()),
            backup_entry_id: Some("configured-unverified-backup".into()),
            dual_path_enabled: true,
            exit_region: "jp".into(),
            exit_node_id: Some("configured-unverified-exit".into()),
            pin_during_match: true,
            ..Default::default()
        };

        // 1. Both entries & exits empty -> NEVER fabricate configured IDs or pin!
        rt.mark_match_activity(now_unix_ms());
        let tel_both_empty = rt.reconcile(cfg.clone(), false, &[], &[]).await.unwrap();
        assert_eq!(tel_both_empty.active_primary_entry, None);
        assert_eq!(tel_both_empty.active_backup_entry, None);
        assert_eq!(tel_both_empty.active_exit_node, None);
        assert!(!tel_both_empty.match_exit_pinned);

        // 2. Non-empty entries + empty exits -> verified entries only, exit None, NOT pinned!
        let tel_no_exits = rt
            .reconcile(cfg.clone(), false, &entries, &[])
            .await
            .unwrap();
        assert_eq!(tel_no_exits.active_primary_entry.as_deref(), Some("po0-gz"));
        assert_eq!(
            tel_no_exits.active_backup_entry.as_deref(),
            Some("tencent-sh")
        );
        assert_eq!(tel_no_exits.active_exit_node, None);
        assert!(!tel_no_exits.match_exit_pinned);

        // 3. Empty entries + non-empty exits -> entries None, verified exit selected & pinned during match!
        let mut auto_exit_cfg = cfg.clone();
        auto_exit_cfg.exit_node_id = None;
        let tel_init_exit = rt
            .reconcile(auto_exit_cfg.clone(), false, &[], &exits)
            .await
            .unwrap();
        assert_eq!(tel_init_exit.active_primary_entry, None);
        assert_eq!(tel_init_exit.active_backup_entry, None);
        assert_eq!(
            tel_init_exit.active_exit_node.as_deref(),
            Some("jp-tokyo-01")
        );
        // Active match traffic now pins the verified healthy exit even though entries remain empty!
        rt.mark_match_activity(now_unix_ms());
        let tel_no_entries = rt
            .reconcile(auto_exit_cfg.clone(), false, &[], &exits)
            .await
            .unwrap();
        assert_eq!(tel_no_entries.active_primary_entry, None);
        assert_eq!(tel_no_entries.active_backup_entry, None);
        assert_eq!(
            tel_no_entries.active_exit_node.as_deref(),
            Some("jp-tokyo-01")
        );
        assert!(tel_no_entries.match_exit_pinned);

        // Even if a faster JP exit appears while entries are still empty, match-pinned exit is preserved!
        exits.push(GameNodeDescriptor {
            id: "jp-osaka-fast".into(),
            name: "Osaka Fast".into(),
            region: "jp".into(),
            rtt_ms: Some(12.0),
            jitter_ms: Some(0.5),
            loss_pct: Some(0.0),
            score: Some(13.25),
            online: true,
            carrier_group: None,
            udp_endpoint: None,
        });
        let tel_preserved = rt
            .reconcile(auto_exit_cfg.clone(), false, &[], &exits)
            .await
            .unwrap();
        assert_eq!(
            tel_preserved.active_exit_node.as_deref(),
            Some("jp-tokyo-01"),
            "healthy pinned exit must be preserved on partial topology during active match"
        );
        assert!(tel_preserved.match_exit_pinned);

        // When pinned exit goes offline, partial topology degrades cleanly to remaining healthy exit!
        exits[0].online = false;
        let tel_failover = rt
            .reconcile(auto_exit_cfg, false, &[], &exits)
            .await
            .unwrap();
        assert_eq!(
            tel_failover.active_exit_node.as_deref(),
            Some("jp-osaka-fast")
        );

        rt.stop().await;
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test]
    async fn complete_probe_loss_feeds_adaptive_and_reconcile_preserves_budget_throttle() {
        let rt = GameAccelRuntime::new_isolated();
        let (entries, exits) = sample_nodes();
        let adaptive_cfg = GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: true,
            fec_policy: "adaptive".into(),
            ..Default::default()
        };
        let init = rt
            .reconcile(adaptive_cfg, false, &entries, &exits)
            .await
            .unwrap();
        assert_eq!(init.fec_mode_active, "adaptive(off)");

        // Blackhole UDP socket returns 0/N replies (100% loss): 3 consecutive probe windows MUST
        // escalate AdaptiveFecController while reporting `ok: false` and `probed_at_ms: None` (`P1-06`/`P1-07`)!
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bh_addr = blackhole.local_addr().unwrap();
        for _ in 0..3 {
            let out = rt
                .run_real_probe(
                    GameProbeRequest {
                        udp_target: Some(bh_addr.to_string()),
                        probe_count: Some(1),
                        timeout_ms: Some(50),
                        skip_default_stun: true,
                        ..Default::default()
                    },
                    None,
                )
                .await;
            assert!(!out.ok);
            assert!(!out.udp_echo_measured);
            assert_eq!(out.telemetry.probed_at_ms, None);
        }
        assert_eq!(
            rt.telemetry_snapshot().fec_mode_active,
            "adaptive(staggered_burst(4ms))",
            "100% UDP probe loss must feed adaptive controller and escalate protection"
        );
        rt.stop().await;

        // Budget throttling MUST NOT be prematurely cleared by ordinary reconcile/GET (`P1-06`)!
        let rt_b = GameAccelRuntime::new_isolated();
        let rs_cfg = GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: true,
            fec_policy: "rs_parity".into(),
            rs_k: 4,
            rs_r: 2,
            ..Default::default()
        };
        rt_b.reconcile(rs_cfg.clone(), false, &entries, &exits)
            .await
            .unwrap();
        let now = now_unix_ms();
        let big = vec![0xCDu8; 1200];
        for i in 0..500u64 {
            let _ = rt_b
                .process_outbound_packet(Some("game.example.net"), true, true, &big, now + (i % 50))
                .unwrap();
        }
        assert_eq!(
            rt_b.telemetry_snapshot().fec_mode_active,
            "off(budget_throttled)"
        );
        let after_get_reconcile = rt_b
            .reconcile(rs_cfg, false, &entries, &exits)
            .await
            .unwrap();
        assert_eq!(
            after_get_reconcile.fec_mode_active,
            "off(budget_throttled)",
            "reconcile during active cooldown must NOT prematurely wipe budget throttling"
        );
        rt_b.stop().await;
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test]
    async fn failed_default_udp_with_successful_stun_reports_not_ok_and_disabled_reconcile_clears_ids() {
        use meshharbor_vpn_core::game_session::{
            STUN_BINDING_REQUEST, build_stun_binding_response,
        };

        let rt = GameAccelRuntime::new_isolated();
        let (entries, exits) = sample_nodes();
        let enabled_cfg = GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: true,
            exit_region: "jp".into(),
            ..Default::default()
        };
        let active = rt
            .reconcile(enabled_cfg.clone(), false, &entries, &exits)
            .await
            .unwrap();
        assert_eq!(active.active_primary_entry.as_deref(), Some("po0-gz"));
        assert_eq!(active.active_exit_node.as_deref(), Some("jp-tokyo-01"));

        // Mock minimal STUN server that succeeds while default UDP probe has NO target (fails)!
        let stun_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let stun_addr = stun_sock.local_addr().unwrap();
        let s_clone = Arc::clone(&stun_sock);
        let stun_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok(Ok((n, src))) =
                tokio::time::timeout(Duration::from_secs(2), s_clone.recv_from(&mut buf)).await
            {
                if n >= 20 && u16::from_be_bytes([buf[0], buf[1]]) == STUN_BINDING_REQUEST {
                    let mut txn = [0u8; 12];
                    txn.copy_from_slice(&buf[8..20]);
                    let resp = build_stun_binding_response(
                        txn,
                        SocketAddr::from(([198, 51, 100, 9], 40000)),
                        Some(stun_addr),
                        None,
                    );
                    let _ = s_clone.send_to(&resp, src).await;
                }
            }
        });

        let out = rt
            .run_real_probe(
                GameProbeRequest {
                    udp_target: None,
                    direct_udp_target: None,
                    stun_server: Some(stun_addr.to_string()),
                    probe_count: Some(2),
                    timeout_ms: Some(150),
                    skip_default_stun: true,
                },
                None,
            )
            .await;
        stun_task.abort();

        // STUN succeeded, but default UDP probe failed -> MUST report ok=false and probed_at_ms=None (`P1-07`)!
        assert!(out.stun_measured);
        assert!(!out.udp_echo_measured);
        assert!(!out.ok);
        assert_eq!(out.telemetry.probed_at_ms, None);
        assert_eq!(out.telemetry.rtt_ms, None);

        // Disabling via reconcile MUST clear all retained active node IDs (`P1-07`)!
        let mut disabled_cfg = enabled_cfg;
        disabled_cfg.enabled = false;
        let disabled = rt
            .reconcile(disabled_cfg, false, &entries, &exits)
            .await
            .unwrap();
        assert_eq!(disabled.engine_mode, "stopped");
        assert_eq!(disabled.active_primary_entry, None);
        assert_eq!(disabled.active_backup_entry, None);
        assert_eq!(disabled.active_exit_node, None);
        assert!(!disabled.match_exit_pinned);
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test]
    async fn wildcard_dual_clients_unresolved_domain_and_mixed_family_dual_path() {
        use meshharbor_vpn_core::game_fec::GameFecHeader;

        // 1. Wildcard (`port == 0`) dual clients on the same loopback IP (`P0-01` 1a)
        let rt = GameAccelRuntime::new_isolated();
        rt.set_auth_context(Some(test_auth_ctx()));
        let primary_relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let primary_relay_addr = primary_relay.local_addr().unwrap();
        let p_sock = Arc::clone(&primary_relay);
        let primary_task = tokio::spawn(async move {
            let mut per_peer: HashMap<SocketAddr, (GameFecDecoder, GameFecEncoder)> = HashMap::new();
            let mut buf = [0u8; 4096];
            let mut next_sid = 6001u64;
            let mut peer_sids = HashMap::new();
            while let Ok(Ok((n, src))) =
                tokio::time::timeout(Duration::from_secs(6), p_sock.recv_from(&mut buf)).await
            {
                let pkt = &buf[..n];
                if handle_mock_open_if_control(&p_sock, pkt, src, &mut next_sid, &mut peer_sids)
                    .await
                {
                    continue;
                }
                let (sid, dst, mhg1) = decode_mhgs1_inline_mhg1(pkt);
                let (dec, enc) = per_peer.entry(src).or_insert_with(|| {
                    (
                        GameFecDecoder::with_limits(256 * 1024, 250),
                        GameFecEncoder::new(GameFecMode::Off).unwrap(),
                    )
                });
                if let Ok(decoded) = dec.decode_packet_at(mhg1, now_unix_ms()) {
                    for p in decoded {
                        let mut body = b"wc:".to_vec();
                        body.extend_from_slice(&p.payload);
                        for f in enc.encode_packet(&body).unwrap() {
                            let wire = encode_game_udp_inline(sid, dst, &f).unwrap();
                            let _ = p_sock.send_to(&wire, src).await;
                        }
                    }
                }
            }
        });

        let (mut entries, exits) = sample_nodes();
        entries[0].udp_endpoint = Some(primary_relay_addr.to_string());
        let cfg = GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: true,
            entry_mode: "manual".into(),
            primary_entry_id: Some("po0-gz".into()),
            exit_region: "jp".into(),
            exit_node_id: Some("jp-tokyo-01".into()),
            fec_policy: "off".into(),
            ..Default::default()
        };
        rt.reconcile(cfg, false, &entries, &exits).await.unwrap();
        let info = rt.adapter_info().await.expect("adapter running");

        // Register TWO wildcard (`port == 0`) associations from 127.0.0.1.
        // Each session MUST receive its own dedicated loopback UDP port (`P0-01`) so ownership
        // is 100% independent of datagram arrival order!
        let (tcp_a, relay_udp_a) = socks5_udp_associate_client(&info, 0).await;
        let (_tcp_b, relay_udp_b) = socks5_udp_associate_client(&info, 0).await;
        assert_ne!(
            relay_udp_a, relay_udp_b,
            "each SOCKS5 UDP ASSOCIATE session must own a distinct loopback UDP port"
        );
        let client_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_rogue = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst_a = SocketAddr::from(([127, 0, 0, 1], 29001));
        let dst_b = SocketAddr::from(([127, 0, 0, 1], 29002));

        // REVERSED ARRIVAL ORDER: Client B sends its first datagram BEFORE Client A!
        // Because each session has a dedicated loopback UDP port, Client B binds strictly
        // to association B (`_tcp_b`), NEVER stealing association A (`tcp_a`).
        let mut rbuf = [0u8; 2048];
        client_b
            .send_to(&build_socks5_udp_datagram(dst_b, b"wcB-1"), relay_udp_b)
            .await
            .unwrap();
        let (nb, _) = tokio::time::timeout(Duration::from_secs(2), client_b.recv_from(&mut rbuf))
            .await
            .expect("wildcard client B sending first must receive reply")
            .unwrap();
        assert_eq!(parse_socks5_udp_datagram(&rbuf[..nb]).unwrap().1, b"wc:wcB-1");

        client_a
            .send_to(&build_socks5_udp_datagram(dst_a, b"wcA-1"), relay_udp_a)
            .await
            .unwrap();
        let (na, _) = tokio::time::timeout(Duration::from_secs(2), client_a.recv_from(&mut rbuf))
            .await
            .expect("wildcard client A sending second must receive reply")
            .unwrap();
        assert_eq!(parse_socks5_udp_datagram(&rbuf[..na]).unwrap().1, b"wc:wcA-1");

        // An unassociated third loopback client MUST NOT hijack an already-claimed wildcard socket!
        client_rogue
            .send_to(&build_socks5_udp_datagram(dst_a, b"rogue"), relay_udp_b)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), client_rogue.recv_from(&mut rbuf))
                .await
                .is_err(),
            "third unassociated client must not steal claimed wildcard association"
        );

        // Close Client A's TCP socket -> ONLY Client A's association & flows are torn down;
        // Client B's wildcard flow MUST remain 100% functional even though B sent first!
        drop(tcp_a);
        tokio::time::sleep(Duration::from_millis(50)).await;
        client_a
            .send_to(&build_socks5_udp_datagram(dst_a, b"wcA-after-close"), relay_udp_a)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), client_a.recv_from(&mut rbuf))
                .await
                .is_err(),
            "wildcard client A must stop immediately after TCP EOF"
        );
        client_b
            .send_to(&build_socks5_udp_datagram(dst_b, b"wcB-still-ok"), relay_udp_b)
            .await
            .unwrap();
        let (nb2, _) = tokio::time::timeout(Duration::from_secs(2), client_b.recv_from(&mut rbuf))
            .await
            .expect("closing wildcard client A MUST NOT destroy wildcard client B's flows")
            .unwrap();
        let (src_b2, body_b2) = parse_socks5_udp_datagram(&rbuf[..nb2]).unwrap();
        assert_eq!(src_b2, dst_b);
        assert_eq!(body_b2, b"wc:wcB-still-ok");

        // 2. Unresolved destination domains MUST be dropped, NEVER substituting `primary_target` (`P0-01` 1b)
        let flows_before_unres = rt.active_flow_count();
        for bad_host in ["alpha-unresolvable.invalid", "beta-unresolvable.invalid"] {
            let unres_pkt =
                build_socks5_udp_domain_datagram(bad_host, 27015, b"must-drop").unwrap();
            client_b.send_to(&unres_pkt, relay_udp_b).await.unwrap();
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(250), client_b.recv_from(&mut rbuf))
                .await
                .is_err(),
            "unresolved destination domain MUST NOT be forwarded or collapse onto relay address"
        );
        assert_eq!(
            rt.active_flow_count(),
            flows_before_unres,
            "unresolved destination domains must not create flows keyed by primary_target"
        );

        primary_task.abort();
        rt.stop().await;

        // 3. Mixed IPv4/IPv6 dual paths: companion socket selection & live IPv6 backup delivery (`P0-01` 1c)
        let v4_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let v6_bind = UdpSocket::bind("[::1]:0").await;
        if let Ok(v6_raw) = v6_bind {
            let v6_sock = Arc::new(v6_raw);
            let test_shared = make_test_flow_shared(
                FlowKey::DirectBypass {
                    assoc_id: 99,
                    client_udp: SocketAddr::from(([127, 0, 0, 1], 45000)),
                    original_dst: SocketAddr::from(([127, 0, 0, 1], 27015)),
                },
                Arc::clone(&v4_sock),
                Some(Arc::clone(&v6_sock)),
            );
            assert!(test_shared.socket_for_family(false).unwrap().local_addr().unwrap().is_ipv4());
            assert!(test_shared.socket_for_family(true).unwrap().local_addr().unwrap().is_ipv6());

            // Live E2E Dual-Path Race with IPv4 primary + IPv6 backup relay!
            let rt_mix = GameAccelRuntime::new_isolated();
            rt_mix.set_auth_context(Some(test_auth_ctx()));
            let pri_v4 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let bak_v6 = Arc::new(UdpSocket::bind("[::1]:0").await.unwrap());
            let pri_v4_addr = pri_v4.local_addr().unwrap();
            let bak_v6_addr = bak_v6.local_addr().unwrap();

            let (mut mix_entries, mix_exits) = sample_nodes();
            mix_entries[0].udp_endpoint = Some(pri_v4_addr.to_string());
            mix_entries[1].udp_endpoint = Some(bak_v6_addr.to_string());
            let mix_cfg = GameAccelRuntimeConfig {
                enabled: true,
                standalone_without_vpn: true,
                entry_mode: "manual".into(),
                primary_entry_id: Some("po0-gz".into()),
                backup_entry_id: Some("tencent-sh".into()),
                dual_path_enabled: true,
                exit_region: "jp".into(),
                exit_node_id: Some("jp-tokyo-01".into()),
                fec_policy: "dual_path_race".into(),
                ..Default::default()
            };
            let mix_tel = rt_mix
                .reconcile(mix_cfg, false, &mix_entries, &mix_exits)
                .await
                .unwrap();
            assert_eq!(mix_tel.fec_mode_active, "dual_path_race");
            let mix_info = rt_mix.adapter_info().await.unwrap();
            let mix_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (mix_tcp, mix_relay) =
                socks5_udp_associate_client(&mix_info, mix_client.local_addr().unwrap().port())
                    .await;
            let mix_dst = SocketAddr::from(([127, 0, 0, 1], 29555));
            mix_client
                .send_to(
                    &build_socks5_udp_datagram(mix_dst, b"mixed-v4-v6-race"),
                    mix_relay,
                )
                .await
                .unwrap();

            let mut pbuf = [0u8; 2048];
            let mut bbuf = [0u8; 2048];
            let mut mix_next_sid = 7001u64;
            let mut mix_peer_sids = HashMap::new();
            let (p_sid, p_mhg1_bytes) = loop {
                let (pn, psrc) = tokio::time::timeout(Duration::from_secs(2), pri_v4.recv_from(&mut pbuf))
                    .await
                    .expect("IPv4 primary relay must receive OpenGameV1 and idx=0")
                    .unwrap();
                if handle_mock_open_if_control(&pri_v4, &pbuf[..pn], psrc, &mut mix_next_sid, &mut mix_peer_sids)
                    .await
                {
                    continue;
                }
                let (sid, dst, mhg1) = decode_mhgs1_inline_mhg1(&pbuf[..pn]);
                assert_eq!(dst, mix_dst);
                break (sid, mhg1.to_vec());
            };
            let (b_sid, b_mhg1_bytes, bsrc) = loop {
                let (bn, bsrc) =
                    tokio::time::timeout(Duration::from_secs(2), bak_v6.recv_from(&mut bbuf))
                        .await
                        .expect("IPv6 backup relay must receive backup-attach OpenGameV1 and idx=1 via companion IPv6 socket")
                        .unwrap();
                if bn >= 4 && bbuf[..4] == MHGS_CONTROL_MAGIC {
                    if let Ok(GameControlMsg::OpenGame(req)) = GameControlMsg::decode(&bbuf[..bn]) {
                        assert_ne!(
                            req.requested_features & GAME_FEAT_BACKUP_ATTACH,
                            0,
                            "distinct IPv6 backup leg must carry GAME_FEAT_BACKUP_ATTACH"
                        );
                        let acc = GameControlMsg::GameAccept(GameAcceptV1 {
                            status: 0,
                            session_id: p_sid,
                            relay_udp_port: bak_v6.local_addr().unwrap().port(),
                            destination_id: 0,
                            max_payload: req.requested_max_payload,
                            idle_timeout_secs: 60,
                            accepted_features: req.requested_features & !GAME_FEAT_BACKUP_ATTACH,
                            public_bind_port: 44445,
                            message: String::new(),
                        });
                        let _ = bak_v6.send_to(&acc.encode().unwrap(), bsrc).await;
                    }
                    continue;
                }
                let (sid, dst, mhg1) = decode_mhgs1_inline_mhg1(&bbuf[..bn]);
                assert_eq!(dst, mix_dst);
                break (sid, mhg1.to_vec(), bsrc);
            };
            assert_eq!(p_sid, b_sid);
            let (phdr, ppay) = GameFecHeader::decode(&p_mhg1_bytes).unwrap();
            let (bhdr, bpay) = GameFecHeader::decode(&b_mhg1_bytes).unwrap();
            assert_eq!(phdr.idx, 0);
            assert_eq!(bhdr.idx, 1);
            assert_eq!(ppay, b"mixed-v4-v6-race");
            assert_eq!(bpay, b"mixed-v4-v6-race");
            assert!(bsrc.is_ipv6(), "backup leg must originate from companion IPv6 socket");

            // Reply ONLY from the IPv6 backup relay -> companion reader must decode & forward to client!
            let mut b_enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
            for frame in b_enc.encode_packet(b"bak-v6-reply").unwrap() {
                let wire = encode_game_udp_inline(p_sid, mix_dst, &frame).unwrap();
                bak_v6.send_to(&wire, bsrc).await.unwrap();
            }
            let (cn, _) =
                tokio::time::timeout(Duration::from_secs(2), mix_client.recv_from(&mut rbuf))
                    .await
                    .expect("companion IPv6 reader must forward reply back to client")
                    .unwrap();
            let (c_src, c_body) = parse_socks5_udp_datagram(&rbuf[..cn]).unwrap();
            assert_eq!(c_src, mix_dst);
            assert_eq!(c_body, b"bak-v6-reply");

            drop(mix_tcp);
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(rt_mix.active_flow_count(), 0);
            rt_mix.stop().await;
        }
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test]
    async fn late_flow_insert_and_staggered_enqueue_rejected_after_remove_association() {
        let rt = GameAccelRuntime::new_isolated();
        let (entries, exits) = sample_nodes();
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap();
        let cfg = GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: true,
            fec_policy: "staggered_burst".into(),
            stagger_ms: 40,
            ..Default::default()
        };
        rt.reconcile(cfg, false, &entries, &exits).await.unwrap();

        let guard = rt
            .core
            .register_association(IpAddr::V4(Ipv4Addr::LOCALHOST), 44123);
        let aid = guard.assoc_id;

        // Simulate TCP EOF tearing down the association BEFORE an in-flight outbound coroutine
        // completes DNS / socket bind (`P1-02`).
        drop(guard);
        assert!(!rt.core.is_association_alive(aid));

        // 1. Late flow insertion MUST be rejected atomically and abort its spawned reader task!
        let orphan_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let reader_handle = tokio::spawn(async {
            std::future::pending::<()>().await;
        });
        let reader_abort = reader_handle.abort_handle();
        let shared = Arc::new(make_test_flow_shared(
            FlowKey::DirectBypass {
                assoc_id: aid,
                client_udp: SocketAddr::from(([127, 0, 0, 1], 44123)),
                original_dst: sink_addr,
            },
            Arc::clone(&orphan_sock),
            None,
        ));
        let inserted = rt
            .core
            .insert_flow_if_associated(Arc::new(FlowEntry::new(shared, reader_abort)));
        assert!(
            inserted.is_none(),
            "late insert_flow_if_associated after remove_association MUST return None"
        );
        assert_eq!(rt.active_flow_count(), 0);
        let join_res = tokio::time::timeout(Duration::from_millis(200), reader_handle)
            .await
            .expect("aborted reader handle must finish immediately");
        assert!(
            join_res.is_err(),
            "rejected candidate flow reader task MUST be aborted immediately"
        );

        // 2. Late staggered enqueue (direct & via outbound dispatch) MUST be rejected atomically!
        let enq_ok = rt.core.enqueue_staggered_if_associated(
            now_unix_ms(),
            40,
            Some(aid),
            sink_addr,
            Some(UpstreamUdpSender::Os(orphan_sock)),
            b"late-stagger".to_vec(),
        );
        assert!(
            !enq_ok,
            "late enqueue_staggered_if_associated after remove_association MUST return false"
        );
        assert_eq!(rt.pending_staggered_count(), 0);

        let disp = rt
            .core
            .process_outbound_packet_with_target(
                Some("game.example.net"),
                Some(sink_addr),
                true,
                true,
                b"late-outbound-stagger",
                now_unix_ms(),
                Some(sink_addr),
                Some(aid),
                None,
            )
            .unwrap();
        assert!(
            matches!(
                disp,
                OutboundGameDispatch::FecProtected {
                    staggered_queued: 0,
                    ..
                }
            ),
            "late outbound staggered enqueue for dead association MUST queue 0 packets"
        );
        assert_eq!(rt.pending_staggered_count(), 0);

        rt.stop().await;
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test]
    async fn concurrent_probes_stay_consistent_and_delayed_probe_after_disable_is_discarded() {
        use meshharbor_vpn_core::game_session::GameUdpProbePacket;

        // 1. Concurrent failed & successful probes MUST NEVER contaminate each other (`P1-07`)!
        let rt = GameAccelRuntime::new_isolated();
        let (entries, exits) = sample_nodes();
        let cfg = GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: true,
            fec_policy: "adaptive".into(),
            ..Default::default()
        };
        let init = rt
            .reconcile_at_config_gen(Some(1), cfg.clone(), false, &entries, &exits)
            .await
            .unwrap();
        let echo_target: SocketAddr = init.local_udp_endpoint.unwrap().parse().unwrap();

        for _ in 0..8 {
            let rt_ok = Arc::clone(&rt);
            let rt_fail = Arc::clone(&rt);
            let req_ok = GameProbeRequest {
                udp_target: Some(echo_target.to_string()),
                probe_count: Some(3),
                timeout_ms: Some(150),
                skip_default_stun: true,
                ..Default::default()
            };
            let req_fail = GameProbeRequest {
                udp_target: None,
                probe_count: Some(2),
                timeout_ms: Some(60),
                skip_default_stun: true,
                ..Default::default()
            };
            let (out_ok, out_fail) =
                tokio::join!(rt_ok.run_real_probe(req_ok, None), rt_fail.run_real_probe(req_fail, None));
            assert!(out_ok.ok && out_ok.udp_echo_measured);
            assert!(out_ok.telemetry.rtt_ms.is_some());
            assert!(out_ok.telemetry.probed_at_ms.is_some());

            assert!(!out_fail.ok && !out_fail.udp_echo_measured);
            assert_eq!(
                out_fail.telemetry.rtt_ms, None,
                "failed probe MUST NEVER return concurrent probe's non-null rtt_ms"
            );
            assert_eq!(
                out_fail.telemetry.probed_at_ms, None,
                "failed probe MUST NEVER return concurrent probe's non-null probed_at_ms"
            );
        }

        // 2. Delayed probe completing AFTER disable MUST NOT mutate probe_cache or resurrect FEC (`P1-07`)!
        //    (a) Seed 2 loss windows so a 3rd loss window would escalate adaptive FEC if applied.
        for _ in 0..2 {
            let _ = rt.observe_adaptive_window(AdaptiveWindowSample {
                loss_pct: 100.0,
                burst_loss_detected: true,
                pps: 60.0,
                rtt_inflation_ms: 0.0,
                has_independent_second_path: false,
            });
        }
        //    Clear probe cache before starting delayed probe.
        let _ = rt
            .run_real_probe(
                GameProbeRequest {
                    udp_target: None,
                    skip_default_stun: true,
                    ..Default::default()
                },
                None,
            )
            .await;
        assert_eq!(rt.telemetry_snapshot().probed_at_ms, None);

        //    Start a delayed MHGP echo responder (sleeps 120ms before answering).
        let slow_echo = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let slow_echo_addr = slow_echo.local_addr().unwrap();
        let slow_sock = Arc::clone(&slow_echo);
        let slow_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok(Ok((n, src))) =
                tokio::time::timeout(Duration::from_secs(2), slow_sock.recv_from(&mut buf)).await
                && let Ok(req) = GameUdpProbePacket::decode(&buf[..n])
                && !req.is_response
                && let Ok(resp) = req.to_response().encode()
            {
                tokio::time::sleep(Duration::from_millis(120)).await;
                let _ = slow_sock.send_to(&resp, src).await;
            }
        });

        let rt_probe = Arc::clone(&rt);
        let probe_handle = tokio::spawn(async move {
            rt_probe
                .run_real_probe(
                    GameProbeRequest {
                        udp_target: Some(slow_echo_addr.to_string()),
                        probe_count: Some(1),
                        timeout_ms: Some(400),
                        skip_default_stun: true,
                        ..Default::default()
                    },
                    None,
                )
                .await
        });

        // Disable runtime while probe is in flight!
        tokio::time::sleep(Duration::from_millis(25)).await;
        let mut disabled_cfg = cfg.clone();
        disabled_cfg.enabled = false;
        let after_dis = rt
            .reconcile_at_config_gen(Some(2), disabled_cfg, false, &entries, &exits)
            .await
            .unwrap();
        assert_eq!(after_dis.engine_mode, "stopped");
        assert_eq!(after_dis.fec_mode_active, "off");

        let delayed_out = probe_handle.await.unwrap();
        slow_task.abort();
        assert!(
            !delayed_out.ok,
            "delayed probe completing after disable must be discarded"
        );
        let snap = rt.telemetry_snapshot();
        assert_eq!(snap.engine_mode, "stopped");
        assert_eq!(snap.fec_mode_active, "off");
        assert_eq!(
            snap.probed_at_ms, None,
            "delayed probe after disable MUST NOT pollute probe_cache"
        );
        assert_eq!(snap.rtt_ms, None);

        // Even a direct adaptive window observation after disable MUST NOT resurrect old configured_policy!
        let after_obs = rt
            .observe_adaptive_window(AdaptiveWindowSample {
                loss_pct: 100.0,
                burst_loss_detected: true,
                pps: 60.0,
                rtt_inflation_ms: 0.0,
                has_independent_second_path: false,
            })
            .unwrap();
        assert_eq!(
            after_obs, "off",
            "disable MUST clear configured_policy to Off so adaptive observation cannot resurrect FEC"
        );
        assert_eq!(rt.telemetry_snapshot().fec_mode_active, "off");

        // Part 3 (`P1-07` VPN-only disconnect -> reconnect under IDENTICAL config & config_gen):
        // With `standalone_without_vpn = false`, VPN disconnecting and reconnecting without
        // modifying `cfg` or `config_gen` MUST still bump `config_change_gen` and discard
        // any delayed probe started before the VPN disconnect!
        let rt_vpn = GameAccelRuntime::new_isolated();
        let vpn_dep_cfg = GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: false,
            fec_policy: "adaptive".into(),
            ..Default::default()
        };
        rt_vpn
            .reconcile_at_config_gen(Some(10), vpn_dep_cfg.clone(), true, &entries, &exits)
            .await
            .unwrap();

        let slow_echo2 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let slow_echo2_addr = slow_echo2.local_addr().unwrap();
        let slow_sock2 = Arc::clone(&slow_echo2);
        let slow_task2 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok(Ok((n, src))) =
                tokio::time::timeout(Duration::from_secs(2), slow_sock2.recv_from(&mut buf)).await
                && let Ok(req) = GameUdpProbePacket::decode(&buf[..n])
                && !req.is_response
                && let Ok(resp) = req.to_response().encode()
            {
                tokio::time::sleep(Duration::from_millis(120)).await;
                let _ = slow_sock2.send_to(&resp, src).await;
            }
        });

        let rt_vpn_probe = Arc::clone(&rt_vpn);
        let vpn_probe_handle = tokio::spawn(async move {
            rt_vpn_probe
                .run_real_probe(
                    GameProbeRequest {
                        udp_target: Some(slow_echo2_addr.to_string()),
                        probe_count: Some(1),
                        timeout_ms: Some(400),
                        skip_default_stun: true,
                        ..Default::default()
                    },
                    None,
                )
                .await
        });

        tokio::time::sleep(Duration::from_millis(25)).await;
        // VPN disconnects, then reconnects under the EXACT SAME config & config_gen=10!
        rt_vpn
            .reconcile_at_config_gen(Some(10), vpn_dep_cfg.clone(), false, &entries, &exits)
            .await
            .unwrap();
        rt_vpn
            .reconcile_at_config_gen(Some(10), vpn_dep_cfg.clone(), true, &entries, &exits)
            .await
            .unwrap();

        let vpn_delayed_out = vpn_probe_handle.await.unwrap();
        slow_task2.abort();
        assert!(
            !vpn_delayed_out.ok,
            "delayed probe across VPN-only disconnect/reconnect under identical config MUST be discarded"
        );
        assert_eq!(rt_vpn.telemetry_snapshot().probed_at_ms, None);
        rt_vpn.stop().await;
    }

    #[cfg(feature = "vpn-ingress")]
    #[tokio::test]
    async fn e2e_socks5_udp_through_live_game_relay_direct_exit_hybrid_and_entry_to_exit() {
        use meshharbor_vpn_core::flow_proto::{NodeAuthTable, UserVpnGrant};
        use meshharbor_vpn_core::ingress::game_relay::{GameRelayConfig, GameRelayServer};
        use meshharbor_vpn_core::ingress::{IngressNodeRole, IngressRouter};
        use meshharbor_vpn_core::types::NoopSocketBinder;
        use std::collections::HashSet;

        let auth_ctx = test_auth_ctx();
        let auth_table = NodeAuthTable::new();
        let mut allowed_exits = HashSet::new();
        allowed_exits.insert("jp-tokyo-01".to_string());
        allowed_exits.insert("hk-edge-01".to_string());
        auth_table.upsert_with_raw_token(
            &auth_ctx.user_token,
            UserVpnGrant {
                user_id: "u-gamer-1".into(),
                credential_rev: auth_ctx.credential_revision,
                allowed_exit_ids: allowed_exits,
                allow_direct_exit: true,
                expires_at_ms: (now_unix_ms() + 120_000) as i64,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
        );

        // Two real UDP echo game servers (Echo 1 & Echo 2) that record the observed Exit source
        // SocketAddr so we prove RFC 4787 Endpoint-Independent Mapping across destinations!
        async fn spawn_udp_echo(prefix: &'static str, reply_every_n: usize) -> (SocketAddr, Arc<StdMutex<Vec<SocketAddr>>>, tokio::task::JoinHandle<()>) {
            let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let addr = sock.local_addr().unwrap();
            let seen = Arc::new(StdMutex::new(Vec::new()));
            let seen_c = Arc::clone(&seen);
            let handle = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let mut count = 0usize;
                while let Ok(Ok((n, src))) =
                    tokio::time::timeout(Duration::from_secs(10), sock.recv_from(&mut buf)).await
                {
                    seen_c.lock().unwrap().push(src);
                    count += 1;
                    if reply_every_n == 0 || count % reply_every_n == 0 {
                        let mut reply = prefix.as_bytes().to_vec();
                        reply.extend_from_slice(&buf[..n]);
                        let _ = sock.send_to(&reply, src).await;
                    }
                }
            });
            (addr, seen, handle)
        }

        let (echo1_addr, echo1_seen, echo1_task) = spawn_udp_echo("e1:", 1).await;
        let (echo2_addr, echo2_seen, echo2_task) = spawn_udp_echo("e2:", 1).await;
        let (asym_addr, _asym_seen, asym_task) = spawn_udp_echo("as:", 2).await;

        // 1. Live Exit GameRelayServer (`jp-tokyo-01`)
        let exit_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "jp-tokyo-01".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        let exit_relay = GameRelayServer::start_with_config(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Arc::clone(&auth_table),
            exit_router,
            GameRelayConfig::default(),
        )
        .await
        .expect("start exit GameRelayServer");

        // 2. Live Entry-only GameRelayServer (`po0-gz`) transiting `jp-tokyo-01` -> exit_relay
        let entry_transit_map = Arc::new(parking_lot::RwLock::new(HashMap::from([(
            "jp-tokyo-01".to_string(),
            exit_relay.local_addr(),
        )])));
        let entry_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Entry {
                node_id: "po0-gz".into(),
                exit_endpoints: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        let entry_relay = GameRelayServer::start_with_config(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Arc::clone(&auth_table),
            entry_router,
            GameRelayConfig {
                transit_exit_game_endpoints: Some(Arc::clone(&entry_transit_map)),
                ..Default::default()
            },
        )
        .await
        .expect("start entry GameRelayServer");

        // 3. Live Hybrid GameRelayServer (`hk-edge-01` locally, transits `jp-tokyo-01` remotely)
        let hybrid_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Hybrid {
                node_id: "hk-edge-01".into(),
                exit_endpoints: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        let hybrid_relay = GameRelayServer::start_with_config(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Arc::clone(&auth_table),
            hybrid_router,
            GameRelayConfig {
                transit_exit_game_endpoints: Some(Arc::clone(&entry_transit_map)),
                ..Default::default()
            },
        )
        .await
        .expect("start hybrid GameRelayServer");

        // === Part A: Direct Exit + RFC 4787 EIM across 2 real game servers + asymmetric loss ===
        let rt_direct = GameAccelRuntime::new_isolated();
        rt_direct.set_auth_context(Some(auth_ctx.clone()));
        let (mut entries, mut exits) = sample_nodes();
        exits[0].udp_endpoint = Some(exit_relay.local_addr().to_string());
        entries[0].udp_endpoint = None;
        entries[1].udp_endpoint = None;
        let cfg_direct = GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: true,
            entry_mode: "manual".into(),
            primary_entry_id: Some("po0-gz".into()),
            exit_region: "jp".into(),
            exit_node_id: Some("jp-tokyo-01".into()),
            fec_policy: "rs_parity".into(),
            rs_k: 2,
            rs_r: 1,
            ..Default::default()
        };
        rt_direct
            .reconcile(cfg_direct, false, &entries, &exits)
            .await
            .unwrap();
        let info_direct = rt_direct.adapter_info().await.unwrap();
        let c_direct = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tcp_direct, relay_direct) =
            socks5_udp_associate_client(&info_direct, c_direct.local_addr().unwrap().port()).await;

        let mut rbuf = [0u8; 2048];
        for i in 0..2u8 {
            c_direct
                .send_to(
                    &build_socks5_udp_datagram(echo1_addr, format!("d1-{i}").as_bytes()),
                    relay_direct,
                )
                .await
                .unwrap();
            c_direct
                .send_to(
                    &build_socks5_udp_datagram(echo2_addr, format!("d2-{i}").as_bytes()),
                    relay_direct,
                )
                .await
                .unwrap();
        }
        let mut got_direct = Vec::new();
        for _ in 0..4 {
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(3), c_direct.recv_from(&mut rbuf))
                    .await
                    .expect("direct exit E2E must deliver all 4 replies")
                    .unwrap();
            let (src, body) = parse_socks5_udp_datagram(&rbuf[..n]).unwrap();
            got_direct.push((src, String::from_utf8_lossy(body).to_string()));
        }
        assert!(got_direct.contains(&(echo1_addr, "e1:d1-0".into())));
        assert!(got_direct.contains(&(echo1_addr, "e1:d1-1".into())));
        assert!(got_direct.contains(&(echo2_addr, "e2:d2-0".into())));
        assert!(got_direct.contains(&(echo2_addr, "e2:d2-1".into())));

        // RFC 4787 Endpoint-Independent Mapping: BOTH echo1 and echo2 MUST see the SAME Exit IP:port!
        let exit_src_1 = echo1_seen.lock().unwrap()[0];
        let exit_src_2 = echo2_seen.lock().unwrap()[0];
        assert_eq!(
            exit_src_1, exit_src_2,
            "RFC 4787 EIM: single session MUST reuse one persistent Exit SocketAddr across game servers"
        );

        // Asymmetric traffic (6 outbound, only 3 downlink replies): downlink loss MUST remain 0.0%!
        for i in 0..6u8 {
            c_direct
                .send_to(
                    &build_socks5_udp_datagram(asym_addr, format!("asym-{i}").as_bytes()),
                    relay_direct,
                )
                .await
                .unwrap();
        }
        for _ in 0..3 {
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(3), c_direct.recv_from(&mut rbuf))
                    .await
                    .expect("asymmetric echo replies must arrive")
                    .unwrap();
            let (src, _) = parse_socks5_udp_datagram(&rbuf[..n]).unwrap();
            assert_eq!(src, asym_addr);
        }
        assert_eq!(
            rt_direct.telemetry_snapshot().raw_loss_pct,
            0.0,
            "asymmetric outbound/inbound packet counts must NOT fabricate false downlink loss"
        );
        drop(tcp_direct);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(rt_direct.active_flow_count(), 0);
        rt_direct.stop().await;

        // === Part B: Entry-only -> Exit authenticated UDP transit E2E ===
        let rt_entry = GameAccelRuntime::new_isolated();
        rt_entry.set_auth_context(Some(auth_ctx.clone()));
        entries[0].udp_endpoint = Some(entry_relay.local_addr().to_string());
        exits[0].udp_endpoint = None;
        let cfg_entry = GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: true,
            entry_mode: "manual".into(),
            primary_entry_id: Some("po0-gz".into()),
            exit_region: "jp".into(),
            exit_node_id: Some("jp-tokyo-01".into()),
            fec_policy: "rs_parity".into(),
            rs_k: 2,
            rs_r: 1,
            ..Default::default()
        };
        rt_entry
            .reconcile(cfg_entry, false, &entries, &exits)
            .await
            .unwrap();
        let info_entry = rt_entry.adapter_info().await.unwrap();
        let c_entry = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tcp_entry, relay_entry) =
            socks5_udp_associate_client(&info_entry, c_entry.local_addr().unwrap().port()).await;
        for i in 0..2u8 {
            c_entry
                .send_to(
                    &build_socks5_udp_datagram(echo1_addr, format!("e2x-{i}").as_bytes()),
                    relay_entry,
                )
                .await
                .unwrap();
        }
        for i in 0..2u8 {
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(3), c_entry.recv_from(&mut rbuf))
                    .await
                    .expect("Entry->Exit transit must deliver game reply")
                    .unwrap();
            let (src, body) = parse_socks5_udp_datagram(&rbuf[..n]).unwrap();
            assert_eq!(src, echo1_addr);
            assert_eq!(body, format!("e1:e2x-{i}").as_bytes());
        }
        drop(tcp_entry);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(rt_entry.active_flow_count(), 0);
        rt_entry.stop().await;

        // === Part C: Hybrid local Exit (`hk-edge-01`) + Hybrid -> Remote Exit (`jp-tokyo-01`) ===
        let rt_hyb = GameAccelRuntime::new_isolated();
        rt_hyb.set_auth_context(Some(auth_ctx.clone()));
        entries[0].udp_endpoint = Some(hybrid_relay.local_addr().to_string());
        for (target_exit, region, tag) in [
            ("hk-edge-01", "hk", "hyb-local"),
            ("jp-tokyo-01", "jp", "hyb-remote"),
        ] {
            let cfg_h = GameAccelRuntimeConfig {
                enabled: true,
                standalone_without_vpn: true,
                entry_mode: "manual".into(),
                primary_entry_id: Some("po0-gz".into()),
                exit_region: region.into(),
                exit_node_id: Some(target_exit.into()),
                fec_policy: "off".into(),
                ..Default::default()
            };
            rt_hyb
                .reconcile(cfg_h, false, &entries, &exits)
                .await
                .unwrap();
            let info_h = rt_hyb.adapter_info().await.unwrap();
            let c_h = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (tcp_h, relay_h) =
                socks5_udp_associate_client(&info_h, c_h.local_addr().unwrap().port()).await;
            c_h.send_to(&build_socks5_udp_datagram(echo2_addr, tag.as_bytes()), relay_h)
                .await
                .unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(3), c_h.recv_from(&mut rbuf))
                .await
                .unwrap_or_else(|_| panic!("{tag} must receive reply"))
                .unwrap();
            let (src, body) = parse_socks5_udp_datagram(&rbuf[..n]).unwrap();
            assert_eq!(src, echo2_addr);
            assert_eq!(body, format!("e2:{tag}").as_bytes());
            drop(tcp_h);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        rt_hyb.stop().await;

        // === Part D: Fail-closed guards (no auth_ctx / no relay endpoint => ZERO leak to original_dst!) ===
        let rt_fc = GameAccelRuntime::new_isolated();
        // Deliberately NO auth_ctx set!
        let mut fc_entries = entries.clone();
        fc_entries[0].udp_endpoint = Some(exit_relay.local_addr().to_string());
        let cfg_fc = GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: true,
            entry_mode: "manual".into(),
            primary_entry_id: Some("po0-gz".into()),
            exit_region: "jp".into(),
            exit_node_id: Some("jp-tokyo-01".into()),
            fec_policy: "off".into(),
            ..Default::default()
        };
        rt_fc
            .reconcile(cfg_fc.clone(), false, &fc_entries, &exits)
            .await
            .unwrap();
        let info_fc = rt_fc.adapter_info().await.unwrap();
        let c_fc = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_tcp_fc, relay_fc) =
            socks5_udp_associate_client(&info_fc, c_fc.local_addr().unwrap().port()).await;
        let before_e1 = echo1_seen.lock().unwrap().len();
        c_fc.send_to(&build_socks5_udp_datagram(echo1_addr, b"no-auth-no-leak"), relay_fc)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(180), c_fc.recv_from(&mut rbuf))
                .await
                .is_err(),
            "missing auth_ctx MUST fail closed and never leak directly to original_dst"
        );
        assert_eq!(echo1_seen.lock().unwrap().len(), before_e1);

        // With auth_ctx but NO relay endpoint -> STILL fail closed with zero leak to original_dst!
        rt_fc.set_auth_context(Some(auth_ctx));
        fc_entries[0].udp_endpoint = None;
        let mut fc_exits = exits.clone();
        fc_exits[0].udp_endpoint = None;
        rt_fc
            .reconcile(cfg_fc, false, &fc_entries, &fc_exits)
            .await
            .unwrap();
        c_fc.send_to(&build_socks5_udp_datagram(echo1_addr, b"no-relay-no-leak"), relay_fc)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(180), c_fc.recv_from(&mut rbuf))
                .await
                .is_err(),
            "missing relay endpoint MUST fail closed and never fall back to original_dst"
        );
        assert_eq!(echo1_seen.lock().unwrap().len(), before_e1);

        rt_fc.stop().await;
        hybrid_relay.stop().await;
        entry_relay.stop().await;
        exit_relay.stop().await;
        echo1_task.abort();
        echo2_task.abort();
        asym_task.abort();
    }

    #[test]
    fn overlay_only_ip_distinguishes_overlay_from_loopback_and_public() {
        assert!(is_overlay_only_ip("100.65.72.12".parse().unwrap()));
        assert!(is_overlay_only_ip("100.127.255.254".parse().unwrap()));
        assert!(is_overlay_only_ip("fd72:6f6f:6d6c::12".parse().unwrap()));
        assert!(!is_overlay_only_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_overlay_only_ip("::1".parse().unwrap()));
        assert!(!is_overlay_only_ip("81.71.126.162".parse().unwrap()));
        assert!(!is_overlay_only_ip("1.1.1.1".parse().unwrap()));
    }

    #[cfg(all(feature = "vpn-client", feature = "overlay-netstack"))]
    #[tokio::test]
    async fn explicit_netstack_mode_fails_closed_for_overlay_probe_when_handle_absent() {
        let rt = GameAccelRuntime::new_isolated();
        let (_tx, rx) = tokio::sync::watch::channel(None);
        rt.set_overlay_netstack("test-org".to_string(), true, rx);

        let overlay_target: SocketAddr = "100.65.72.12:43650".parse().unwrap();
        assert!(rt.core.should_use_netstack_for_target(overlay_target));
        assert!(!rt.core.should_use_netstack_for_target("127.0.0.1:43650".parse().unwrap()));
        assert!(!rt.core.should_use_netstack_for_target("1.1.1.1:53".parse().unwrap()));

        let outcome = rt
            .run_real_probe(
                GameProbeRequest {
                    udp_target: Some(overlay_target.to_string()),
                    probe_count: Some(2),
                    timeout_ms: Some(100),
                    skip_default_stun: true,
                    ..Default::default()
                },
                None,
            )
            .await;
        assert!(!outcome.udp_echo_measured);
        assert!(
            outcome
                .notes
                .iter()
                .any(|n| n.contains("overlay userspace netstack is not active yet")),
            "expected explicit fail-closed netstack note, got {:?}",
            outcome.notes
        );
    }

    #[cfg(all(feature = "vpn-client", feature = "overlay-netstack"))]
    #[tokio::test]
    async fn netstack_overlay_udp_probe_and_flow_socket_roundtrip_end_to_end() {
        use tunnel_core::overlay::netstack::Netstack;
        use tunnel_core::overlay::tun::TunIo;

        let client_ip = Ipv4Addr::new(100, 65, 10, 1);
        let server_ip = Ipv4Addr::new(100, 65, 10, 2);
        let client_ns = Netstack::start(client_ip, 10, 1280);
        let server_ns = Netstack::start(server_ip, 10, 1280);

        // Wire the two userspace smoltcp stacks directly back-to-back like a WireGuard link.
        let c_tun_tx = client_ns.tun.clone();
        let s_tun_rx = server_ns.tun.clone();
        let pump_c2s = tokio::spawn(async move {
            while let Ok(pkt) = c_tun_tx.read_packet().await {
                if s_tun_rx.write_packet(&pkt).await.is_err() {
                    break;
                }
            }
        });
        let s_tun_tx = server_ns.tun.clone();
        let c_tun_rx = client_ns.tun.clone();
        let pump_s2c = tokio::spawn(async move {
            while let Ok(pkt) = s_tun_tx.read_packet().await {
                if c_tun_rx.write_packet(&pkt).await.is_err() {
                    break;
                }
            }
        });

        // Start a real MHGP echo responder on `server_ns` (simulating po0-gz:43650 over overlay).
        let mut srv_udp = server_ns.handle.udp_bind().await.expect("server udp_bind");
        let srv_addr = SocketAddr::new(IpAddr::V4(server_ip), srv_udp.local_port());
        let responder = tokio::spawn(async move {
            while let Ok((pkt, from)) = srv_udp.recv_from().await {
                if let Ok(req) = GameUdpProbePacket::decode(&pkt)
                    && !req.is_response
                {
                    let mut resp = Vec::with_capacity(MHGP_PROBE_HEADER_LEN);
                    if req.to_response().encode_append(&mut resp).is_ok() {
                        let _ = srv_udp.send_to(&resp, from).await;
                    }
                }
            }
        });

        // Attach the live client netstack handle to GameAccelRuntime (identical to Windows netstack mode).
        let rt = GameAccelRuntime::new_isolated();
        let (_tx, rx) = tokio::sync::watch::channel(Some(client_ns.handle.clone()));
        rt.set_overlay_netstack("test-org".to_string(), true, rx);
        let (entries, exits) = sample_nodes();
        rt.reconcile(
            GameAccelRuntimeConfig {
                enabled: true,
                ..Default::default()
            },
            false,
            &entries,
            &exits,
        )
        .await
        .expect("reconcile enabled");

        // 1. Real `run_real_probe` against the overlay IP MUST succeed over netstack with 0% loss.
        let outcome = rt
            .run_real_probe(
                GameProbeRequest {
                    udp_target: Some(srv_addr.to_string()),
                    probe_count: Some(4),
                    timeout_ms: Some(1500),
                    skip_default_stun: true,
                    ..Default::default()
                },
                None,
            )
            .await;
        assert!(
            outcome.udp_echo_measured,
            "expected udp_echo_measured=true over userspace netstack, got {:?}",
            outcome
        );
        assert!(outcome.telemetry.rtt_ms.is_some());
        assert_eq!(outcome.telemetry.loss_pct, 0.0);

        // 2. Real flow socket `bind_upstream_udp_for_target` MUST also route via netstack.
        let (up_tx, mut up_rx) = bind_upstream_udp_for_target(srv_addr, &rt.core)
            .await
            .expect("bind_upstream_udp_for_target via netstack");
        assert!(matches!(up_tx, UpstreamUdpSender::Netstack(_)));
        let req = GameUdpProbePacket::request(0x55AA_1234, 0, 7, 999, 0);
        let mut wire = Vec::new();
        req.encode_append(&mut wire).unwrap();
        up_tx.send_to(&wire, srv_addr).await.expect("netstack send_to");

        let mut rx_buf = [0u8; 256];
        let (n, peer) = tokio::time::timeout(Duration::from_secs(2), up_rx.recv_from(&mut rx_buf))
            .await
            .expect("netstack recv timeout")
            .expect("netstack recv error");
        assert_eq!(peer, srv_addr);
        let decoded = GameUdpProbePacket::decode(&rx_buf[..n]).expect("decode MHGP response");
        assert!(decoded.is_response);
        assert_eq!(decoded.probe_id, 0x55AA_1234);
        assert_eq!(decoded.seq, 7);

        responder.abort();
        pump_c2s.abort();
        pump_s2c.abort();
    }

    #[cfg(all(feature = "vpn-client", feature = "vpn-ingress", feature = "overlay-netstack"))]
    #[tokio::test]
    async fn valve_sdr_1300b_bidirectional_udp_succeeds_over_mtu_1280_netstack_via_l7_fragmentation() {
        use meshharbor_vpn_core::flow_proto::{NodeAuthTable, UserVpnGrant};
        use meshharbor_vpn_core::ingress::game_relay::{GameRelayConfig, GameRelayServer};
        use meshharbor_vpn_core::ingress::{IngressNodeRole, IngressRouter};
        use meshharbor_vpn_core::types::NoopSocketBinder;
        use std::collections::HashSet;
        use tunnel_core::overlay::netstack::Netstack;
        use tunnel_core::overlay::tun::TunIo;

        // 1. Real back-to-back smoltcp stacks at OVERLAY_MTU=1280 (hard-drops ANY single UDP > 1252B!).
        let client_ip = Ipv4Addr::new(100, 65, 20, 1);
        let relay_ip = Ipv4Addr::new(100, 65, 20, 2);
        let client_ns = Netstack::start(client_ip, 10, 1280);
        let relay_ns = Netstack::start(relay_ip, 10, 1280);

        let c_tun_tx = client_ns.tun.clone();
        let r_tun_rx = relay_ns.tun.clone();
        let pump_c2r = tokio::spawn(async move {
            while let Ok(pkt) = c_tun_tx.read_packet().await {
                if r_tun_rx.write_packet(&pkt).await.is_err() {
                    break;
                }
            }
        });
        let r_tun_tx = relay_ns.tun.clone();
        let c_tun_rx = client_ns.tun.clone();
        let pump_r2c = tokio::spawn(async move {
            while let Ok(pkt) = r_tun_tx.read_packet().await {
                if c_tun_rx.write_packet(&pkt).await.is_err() {
                    break;
                }
            }
        });

        // 2. Real GameRelayServer bridged 1:1 to `relay_ns` at overlay 100.65.20.2 (mtu=1280!).
        let auth_ctx = test_auth_ctx();
        let auth_table = NodeAuthTable::new();
        let mut allowed_exits = HashSet::new();
        allowed_exits.insert("jp-tokyo-01".to_string());
        auth_table.upsert_with_raw_token(
            &auth_ctx.user_token,
            UserVpnGrant {
                user_id: "dota2-user".into(),
                credential_rev: auth_ctx.credential_revision,
                allowed_exit_ids: allowed_exits,
                allow_direct_exit: true,
                expires_at_ms: (now_unix_ms() + 120_000) as i64,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
        );
        let exit_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "jp-tokyo-01".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        let relay = GameRelayServer::start_with_config(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Arc::clone(&auth_table),
            exit_router,
            GameRelayConfig::default(),
        )
        .await
        .expect("start GameRelayServer");
        let relay_os_addr = relay.local_addr();

        let mut ns_relay_sock = relay_ns.handle.udp_bind().await.expect("relay_ns udp_bind");
        let overlay_relay_addr = SocketAddr::new(IpAddr::V4(relay_ip), ns_relay_sock.local_port());
        let ns_relay_tx = ns_relay_sock.sender();
        let os_bridge = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let last_client_ep: Arc<StdMutex<Option<SocketAddr>>> = Arc::new(StdMutex::new(None));

        let b_in = Arc::clone(&os_bridge);
        let lce_in = Arc::clone(&last_client_ep);
        let bridge_in = tokio::spawn(async move {
            while let Ok((pkt, from)) = ns_relay_sock.recv_from().await {
                *lce_in.lock().unwrap() = Some(from);
                let _ = b_in.send_to(&pkt, relay_os_addr).await;
            }
        });
        let b_out = Arc::clone(&os_bridge);
        let lce_out = Arc::clone(&last_client_ep);
        let bridge_out = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, _)) = b_out.recv_from(&mut buf).await {
                assert!(
                    n <= 1252,
                    "relay emitted {n}B UDP frame exceeding mtu=1280 netstack limit (1252B)!"
                );
                let dst_opt = *lce_out.lock().unwrap();
                if let Some(dst) = dst_opt {
                    let _ = ns_relay_tx.send_to(&buf[..n], dst).await;
                }
            }
        });

        // 3. Real UDP echo server simulating Valve Dota 2 SDR server returning a full 1300B reply!
        let echo_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let echo_addr = echo_sock.local_addr().unwrap();
        let es = Arc::clone(&echo_sock);
        let echo_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, src)) = es.recv_from(&mut buf).await {
                let mut reply = buf[..n].to_vec();
                reply[0] ^= 0xFF;
                let _ = es.send_to(&reply, src).await;
            }
        });

        // 4. Configure GameAccelRuntime in Windows netstack mode pointing at overlay_relay_addr.
        let rt = GameAccelRuntime::new_isolated();
        let (_tx, rx) = tokio::sync::watch::channel(Some(client_ns.handle.clone()));
        rt.set_overlay_netstack("test-org".to_string(), true, rx);
        rt.set_auth_context(Some(auth_ctx));
        let (mut entries, mut exits) = sample_nodes();
        exits[0].udp_endpoint = Some(overlay_relay_addr.to_string());
        entries[0].udp_endpoint = None;
        entries[1].udp_endpoint = None;
        rt.reconcile(
            GameAccelRuntimeConfig {
                enabled: true,
                standalone_without_vpn: true,
                entry_mode: "manual".into(),
                primary_entry_id: Some("po0-gz".into()),
                exit_region: "jp".into(),
                exit_node_id: Some("jp-tokyo-01".into()),
                fec_policy: "off".into(),
                ..Default::default()
            },
            false,
            &entries,
            &exits,
        )
        .await
        .expect("reconcile");
        let adapter_info = rt.adapter_info().await.expect("adapter_info");

        // 5. Open real SOCKS5 UDP ASSOCIATE and send a 1300-byte Dota 2 SDR datagram (1334B on wire)!
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_port = client_udp.local_addr().unwrap().port();
        let (_ctrl_tcp, relay_udp) = socks5_udp_associate_client(&adapter_info, client_port).await;
        let mut sdr_payload = vec![0x5Au8; 1300];
        sdr_payload[0] = 0x11;
        sdr_payload[1299] = 0xEE;
        let s5_pkt = build_socks5_udp_datagram(echo_addr, &sdr_payload);
        client_udp.send_to(&s5_pkt, relay_udp).await.unwrap();

        let mut rx_buf = vec![0u8; 2048];
        let (rn, _) = tokio::time::timeout(Duration::from_secs(3), client_udp.recv_from(&mut rx_buf))
            .await
            .expect("1300B Valve SDR roundtrip timed out over mtu=1280 netstack!")
            .expect("client recv");
        let (src_addr, body) = parse_socks5_udp_datagram(&rx_buf[..rn]).expect("parse s5 reply");
        assert_eq!(src_addr, echo_addr);
        assert_eq!(body.len(), 1300);
        assert_eq!(body[0], 0x11 ^ 0xFF);
        assert_eq!(body[1299], 0xEE);

        rt.stop().await;
        echo_task.abort();
        bridge_in.abort();
        bridge_out.abort();
        pump_c2r.abort();
        pump_r2c.abort();
    }
}
