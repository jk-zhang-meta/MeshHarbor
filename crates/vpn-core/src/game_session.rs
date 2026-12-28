// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Pure-Rust Native UDP Game Accelerator Session Protocol, Adaptive FEC Controller,
//! Independent Entry × Exit Route Scorer, Traffic Separation, UDP Echo Probe (`MHGP`),
//! and RFC 8489/5780 STUN NAT Behavior Discovery.
//!
//! Zero external crate additions; compiles cleanly across ALL `meshharbor-vpn-core`
//! feature sets including minimal OpenWrt `--no-default-features` router builds.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;

use crate::game_fec::{
    GAME_FEC_HEADER_LEN, GAME_FEC_MAX_GROUP_SIZE, GAME_FEC_MIN_GROUP_SIZE,
    GAME_RS_SHARD_HEADER_LEN, GameFecMode, MAX_GAME_FEC_PAYLOAD,
};

// ────────────────────────────────────────────────────────────────────────────
// Constants
// ────────────────────────────────────────────────────────────────────────────

/// Recommended conservative gaming TUN MTU guaranteeing zero fragmentation under
/// worst-case IPv6-over-IPv6 WireGuard + 27B native game UDP framing + 19B Inline IPv6
/// + 6B RS shard framing (even over 1492 B PPPoE underlay!).
pub const DEFAULT_GAME_TUN_MTU: u16 = 1360;
/// Standard Ethernet underlay MTU used when computing encapsulation headroom.
pub const STANDARD_UNDERLAY_MTU: usize = 1500;
/// Worst-case PPPoE underlay MTU (`1492 B`) used as the hard fragmentation-safe payload ceiling.
pub const PPPOE_UNDERLAY_MTU: usize = 1492;
/// Fixed steady-state UDP game frame overhead: `[session_id: 8B][dst_id: 2B][MHG1: 17B]`.
pub const GAME_UDP_FIXED_OVERHEAD: usize = 8 + 2 + GAME_FEC_HEADER_LEN;
/// Extra framing overhead for `dst_id == 0` `InlineAddr` IPv4 (`[sub_type: 1B][ip: 4B][port: 2B]`).
pub const GAME_UDP_INLINE_IPV4_OVERHEAD: usize = 7;
/// Extra framing overhead for `dst_id == 0` `InlineAddr` IPv6 (`[sub_type: 1B][ip: 16B][port: 2B]`).
pub const GAME_UDP_INLINE_IPV6_OVERHEAD: usize = 19;
/// Extra payload length prefix carried inside `XorParity` repair frames.
pub const GAME_XOR_PARITY_EXTRA_OVERHEAD: usize = 2;
/// Extra shard framing header carried inside `RsData` / `RsParity` frames (`[orig_len: 2B][crc32: 4B]`).
pub const GAME_RS_PARITY_EXTRA_OVERHEAD: usize = GAME_RS_SHARD_HEADER_LEN;
/// Worst-case application wire framing overhead across all supported formats:
/// steady-state header (27 B) + inline IPv6 (19 B) + RS shard header (6 B) = 52 B.
pub const GAME_UDP_WORST_CASE_OVERHEAD: usize =
    GAME_UDP_FIXED_OVERHEAD + GAME_UDP_INLINE_IPV6_OVERHEAD + GAME_RS_PARITY_EXTRA_OVERHEAD;
/// Hard fragmentation-safe ceiling on raw game UDP payload over a worst-case 1492 B PPPoE
/// underlay with IPv6-over-IPv6 WireGuard (80 + 48 = 128 B) + Inline IPv6 + RS framing (52 B):
/// `1492 - 128 - 52 = 1312 B`.
pub const GAME_MAX_FRAGMENTATION_SAFE_PAYLOAD: usize =
    PPPOE_UNDERLAY_MTU - (40 + 8 + 32) - (40 + 8) - GAME_UDP_WORST_CASE_OVERHEAD;
/// Default negotiated fragmentation-safe raw UDP payload ceiling (`1312 B`, matching TUN MTU 1360
/// and fitting even 1492 B PPPoE under worst-case IPv6-over-IPv6 WG + Inline IPv6 + RS framing).
pub const GAME_DEFAULT_SAFE_MAX_PAYLOAD: u16 = GAME_MAX_FRAGMENTATION_SAFE_PAYLOAD as u16;

/// Control-plane message magic (`"MHGS"`).
pub const MHGS_CONTROL_MAGIC: [u8; 4] = *b"MHGS";
/// Current control-plane protocol version.
pub const MHGS_VERSION: u8 = 1;
/// Native UDP echo probe magic (`"MHGP"`).
pub const MHGP_PROBE_MAGIC: [u8; 4] = *b"MHGP";
/// Native UDP echo probe protocol version.
pub const MHGP_PROBE_VERSION: u8 = 1;
/// Fixed header length of a [`GameUdpProbePacket`] before optional padding.
pub const MHGP_PROBE_HEADER_LEN: usize = 26;
/// Maximum optional padding carried inside a [`GameUdpProbePacket`].
pub const MHGP_MAX_PADDING_LEN: usize = 1350;

/// Maximum UDP payload size safe to transmit over MeshHarbor's `1280 B` overlay MTU
/// (both IPv4 `1280 - 20 - 8 = 1252` and IPv6 `1280 - 40 - 8 = 1232`) with ZERO IP
/// fragmentation and ZERO userspace `smoltcp` netstack drops.
///
/// Any encoded `MHGS1` frame larger than this threshold (e.g. Valve Dota 2 / CS2 1300 B
/// SDR probes -> 1334 B wire frame) is transparently split into `2..=4` `MHGS1` subtype-6
/// fragments when `GAME_FEAT_FRAGMENT` is negotiated, while all normal `<= 1232 B` game
/// tick packets transmit in a single zero-overhead datagram.
pub const GAME_OVERLAY_MAX_UDP_WIRE_BYTES: usize = 1232;
/// Fixed header size of one `GAME_UDP_SUBTYPE_FRAGMENT` packet:
/// `[session_id: 8B][dst_id=0: 2B][sub_type=6: 1B][frag_id: 2B][frag_idx: 1B][frag_total: 1B]`.
pub const GAME_UDP_FRAGMENT_HEADER_LEN: usize = 15;
/// Maximum chunks permitted per fragmented `MHGS1` frame (caps reassembly memory & DoS surface).
pub const GAME_UDP_MAX_FRAGMENTS: u8 = 4;
/// Maximum reassembled `MHGS1` frame length accepted by [`GameUdpFragmentReassembler`].
pub const GAME_UDP_MAX_REASSEMBLED_WIRE_BYTES: usize = 2048;

/// Data-plane `dst_id == 0` sub-frame types.
pub const GAME_UDP_SUBTYPE_INLINE_IPV4: u8 = 1;
pub const GAME_UDP_SUBTYPE_INLINE_IPV6: u8 = 2;
pub const GAME_UDP_SUBTYPE_PROBE_REQ: u8 = 3;
pub const GAME_UDP_SUBTYPE_PROBE_RESP: u8 = 4;
pub const GAME_UDP_SUBTYPE_KEEPALIVE: u8 = 5;
/// Transparent L7 fragment carrying a slice of an oversized `MHGS1` frame so 1300-1472 B
/// game UDP datagrams (e.g. Valve SDR) cross `1280 B` WireGuard/netstack overlays loss-free.
pub const GAME_UDP_SUBTYPE_FRAGMENT: u8 = 6;

/// Capability flags negotiated during `OpenGameV1` / `GameAcceptV1`.
pub const GAME_FEAT_XOR_FEC: u16 = 1 << 0;
pub const GAME_FEAT_DUAL_PATH: u16 = 1 << 1;
pub const GAME_FEAT_EIF_INBOUND: u16 = 1 << 2;
pub const GAME_FEAT_STAGGERED_BURST: u16 = 1 << 3;
pub const GAME_FEAT_KEEPALIVE: u16 = 1 << 4;
pub const GAME_FEAT_RS_FEC: u16 = 1 << 5;
/// Request flag indicating an authenticated `OpenGameV1` is establishing a secondary
/// dual-path backup transit leg on an existing session WITHOUT migrating the primary peer.
pub const GAME_FEAT_BACKUP_ATTACH: u16 = 1 << 6;
/// Transparent L7 fragmentation (`GAME_UDP_SUBTYPE_FRAGMENT`) for oversized game datagrams
/// exceeding the `1280 B` overlay MTU (`GAME_OVERLAY_MAX_UDP_WIRE_BYTES = 1232`).
pub const GAME_FEAT_FRAGMENT: u16 = 1 << 7;

/// Expedited Forwarding (EF) DSCP value (`46`, RFC 3246).
pub const DSCP_EF: u8 = 46;
/// Differentiated Services field byte for DSCP EF with ECN = 0 (`46 << 2 = 0xB8`).
pub const DSCP_EF_TOS: u8 = DSCP_EF << 2;

/// Control-plane status codes returned in [`GameAcceptV1`] / `RegisterDestAck`.
pub const GAME_STATUS_OK: u8 = 0;
pub const GAME_STATUS_UNAUTHORIZED: u8 = 1;
pub const GAME_STATUS_EXIT_DENIED: u8 = 2;
pub const GAME_STATUS_QUOTA_EXCEEDED: u8 = 3;
pub const GAME_STATUS_DEVICE_LIMIT_EXCEEDED: u8 = 4;
pub const GAME_STATUS_SUSPENDED: u8 = 5;
pub const GAME_STATUS_FLOW_LIMIT_EXCEEDED: u8 = 6;
pub const GAME_STATUS_RESOURCE_EXHAUSTED: u8 = 7;
pub const GAME_STATUS_INVALID_REQUEST: u8 = 8;
pub const GAME_STATUS_INTERNAL_ERROR: u8 = 9;
/// Retryable busy/contention error (e.g. session migration queue full or timed out);
/// existing mapping & Exit `IP:port` are preserved intact.
pub const GAME_STATUS_BUSY: u8 = 10;
/// Alias for retryable contention status [`GAME_STATUS_BUSY`].
pub const GAME_STATUS_RETRY: u8 = GAME_STATUS_BUSY;

const MAX_DEVICE_ID_LEN: usize = 64;
const MAX_EXIT_ID_LEN: usize = 128;
const MAX_ACCEPT_MSG_LEN: usize = 256;

const CTRL_TYPE_OPEN_GAME: u8 = 1;
const CTRL_TYPE_GAME_ACCEPT: u8 = 2;
const CTRL_TYPE_REGISTER_DEST: u8 = 3;
const CTRL_TYPE_REGISTER_DEST_ACK: u8 = 4;
const CTRL_TYPE_CLOSE_SESSION: u8 = 5;
const CTRL_TYPE_SET_DOWNLINK_FEC: u8 = 6;
const CTRL_TYPE_REGISTER_BACKUP_PEER: u8 = 7;
const CTRL_TYPE_DOWNLINK_TELEMETRY: u8 = 8;

const DEFAULT_ADAPTIVE_ESCALATE_WINDOWS: u8 = 3;
const DEFAULT_ADAPTIVE_DEESCALATE_WINDOWS: u8 = 15;
const DEFAULT_ADAPTIVE_DEADLINE_MS: u64 = 10;
const DEFAULT_ADAPTIVE_RTT_INFLATION_MS: f64 = 25.0;
const DEFAULT_STAGGER_MS: u16 = 4;

// RFC 8489 / RFC 5780 STUN constants
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;
const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const STUN_ATTR_CHANGE_REQUEST: u16 = 0x0003;
const STUN_ATTR_SOURCE_ADDRESS_LEGACY: u16 = 0x0004;
const STUN_ATTR_CHANGED_ADDRESS_LEGACY: u16 = 0x0005;
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const STUN_ATTR_RESPONSE_ORIGIN: u16 = 0x802B;
const STUN_ATTR_OTHER_ADDRESS: u16 = 0x802C;

fn default_true() -> bool {
    true
}

// ────────────────────────────────────────────────────────────────────────────
// 1. Independent Entry × Exit Selection & Transport Policies
// ────────────────────────────────────────────────────────────────────────────

/// Entry selection strategy completely decoupled from the active VPN proxy group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GameEntryMode {
    #[default]
    Auto,
    Manual,
}

/// Independent Game Entry selector choosing Primary + Warm Backup domestic/nearest
/// HarborFabric Entry nodes for Dual-Path First-Packet-Wins racing & hitless failover.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GameAccelEntrySelection {
    #[serde(default)]
    pub mode: GameEntryMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_entry_id: Option<String>,
}

/// Exit selection strategy completely decoupled from the active VPN exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GameExitMode {
    #[default]
    Auto,
    Manual,
}

/// Independent Game Exit selector choosing the Exit closest to the target game server
/// region and pinning it for the entire match so public `IP:port` never changes across
/// Entry failover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameAccelExitSelection {
    #[serde(default)]
    pub mode: GameExitMode,
    /// Target game server region (`"auto"`, `"hk"`, `"jp"`, `"sg"`, `"us-west"`, `"eu"`, ...).
    #[serde(default)]
    pub exit_region: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_node_id: Option<String>,
    /// Strictly pin the selected Exit during an active match (default `true`).
    #[serde(default = "default_true")]
    pub pin_during_match: bool,
}

impl Default for GameAccelExitSelection {
    fn default() -> Self {
        Self {
            mode: GameExitMode::default(),
            exit_region: String::new(),
            exit_node_id: None,
            pin_during_match: true,
        }
    }
}

/// Primary transport path mode for MeshHarbor's Game Accelerator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GameTransportPathMode {
    /// Standalone desktop native TUN or OpenWrt `nftables` TPROXY straight into pure-Rust
    /// `GameRelayServer` (0 Mihomo, 0 Go GC pauses, 0 SOCKS5 hop).
    #[default]
    PureRustNative,
    /// Conflict-free coexistence while desktop Mihomo VPN is simultaneously ON.
    CoexistWithVpn,
}

/// High-level anti-loss redundancy policy for a game session direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GameFecPolicy {
    /// Directional adaptive controller driven by 1 s loss/burst/RTT-inflation telemetry.
    #[default]
    Adaptive,
    /// Zero redundancy overhead (`MHG1 Off`).
    Off,
    /// Block XOR single-parity FEC (`k` in `2..=8`).
    XorParity(u8),
    /// UDPspeeder-grade `GF(2^8)` Reed-Solomon multi-erasure FEC (`k` in `2..=8`, `r` in `1..=4`).
    RsParity { k: u8, r: u8 },
    /// Simultaneous transmission over two independent healthy Entry paths (first-packet-wins).
    DualPathRace,
    /// Single-uplink time-staggered duplicate copy (`stagger_ms` default `4 ms`) for Wi-Fi bursts.
    StaggeredBurst { stagger_ms: u16 },
}

impl GameFecPolicy {
    /// Validate policy parameters fail-closed.
    pub fn validate(self) -> Result<()> {
        match self {
            Self::XorParity(k) => GameFecMode::xor_parity(k).map(|_| ()),
            Self::RsParity { k, r } => GameFecMode::rs_parity(k, r).map(|_| ()),
            Self::StaggeredBurst { stagger_ms } => {
                if stagger_ms == 0 || stagger_ms > 50 {
                    bail!("StaggeredBurst stagger_ms must be in 1..=50 ms, got {stagger_ms}");
                }
                Ok(())
            }
            Self::Adaptive | Self::Off | Self::DualPathRace => Ok(()),
        }
    }

    /// Map policy to its baseline `MHG1` wire framing mode.
    ///
    /// Note: [`GameFecPolicy::Adaptive`] starts at `Off` and MUST be driven at runtime by
    /// [`AdaptiveFecController`] via [`Self::resolve_effective_downlink`]; [`GameFecPolicy::DualPathRace`]
    /// requires 2 distinct authenticated transit peers or falls back honestly.
    pub fn to_wire_fec_mode(self) -> Result<GameFecMode> {
        self.validate()?;
        Ok(match self {
            Self::Adaptive | Self::Off => GameFecMode::Off,
            Self::XorParity(k) => GameFecMode::xor_parity(k)?,
            Self::RsParity { k, r } => GameFecMode::rs_parity(k, r)?,
            Self::DualPathRace | Self::StaggeredBurst { .. } => GameFecMode::DualDuplicate,
        })
    }

    /// Resolve a negotiated downlink policy into the exact runtime `(effective_policy, wire_mode)`
    /// given the session's live [`AdaptiveFecController`] state, whether a second independent
    /// authenticated transit peer is registered, and the session's negotiated `accepted_features`
    /// capability bitmask (`GAME_FEAT_*`).
    ///
    /// Strictly enforces negotiated capabilities:
    /// - Never emits `RsParity` unless `GAME_FEAT_RS_FEC` is accepted (falls back to `XorParity`
    ///   when `GAME_FEAT_XOR_FEC` is accepted, else `Off`).
    /// - Never emits `StaggeredBurst` unless `GAME_FEAT_STAGGERED_BURST` is accepted (falls back
    ///   to `Off`).
    /// - Never emits `DualPathRace` unless `has_backup_peer && GAME_FEAT_DUAL_PATH` (falls back
    ///   to `StaggeredBurst` if accepted, else `Off`; never double-sends to one socket at `t = 0`).
    pub fn resolve_effective_downlink(
        self,
        adaptive: &AdaptiveFecController,
        has_backup_peer: bool,
        accepted_features: u16,
    ) -> Result<(GameFecPolicy, GameFecMode)> {
        self.validate()?;
        let allow_xor = (accepted_features & GAME_FEAT_XOR_FEC) != 0;
        let allow_rs = (accepted_features & GAME_FEAT_RS_FEC) != 0;
        let allow_dual = (accepted_features & GAME_FEAT_DUAL_PATH) != 0;
        let allow_stagger = (accepted_features & GAME_FEAT_STAGGERED_BURST) != 0;

        let raw = match self {
            Self::Adaptive => adaptive.current_decision().policy,
            other => other,
        };
        let effective = match raw {
            Self::Off | Self::Adaptive => Self::Off,
            Self::XorParity(k) => {
                if allow_xor {
                    Self::XorParity(k)
                } else {
                    Self::Off
                }
            }
            Self::RsParity { k, r } => {
                if allow_rs {
                    Self::RsParity { k, r }
                } else if allow_xor {
                    Self::XorParity(k)
                } else {
                    Self::Off
                }
            }
            Self::DualPathRace => {
                if has_backup_peer && allow_dual {
                    Self::DualPathRace
                } else if allow_stagger {
                    Self::StaggeredBurst {
                        stagger_ms: DEFAULT_STAGGER_MS,
                    }
                } else {
                    Self::Off
                }
            }
            Self::StaggeredBurst { stagger_ms } => {
                if allow_stagger {
                    Self::StaggeredBurst { stagger_ms }
                } else {
                    Self::Off
                }
            }
        };
        Ok((effective, effective.to_wire_fec_mode()?))
    }
}

// ────────────────────────────────────────────────────────────────────────────
// 2. Ordered Traffic Separation & Redundancy Bandwidth Budget Guard
// ────────────────────────────────────────────────────────────────────────────

/// Strictly ordered game traffic priority classes (`DaemonBypass` > `BulkCdn` >
/// `MatchUdp` > `VoiceUdp` > `LoginStoreTcp` > `DefaultPolicy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GameTrafficClass {
    /// Daemon, overlay transport, and control-plane packets (always bypass interception).
    DaemonBypass = 1,
    /// Known game CDN, patch, and download hosts (ordinary bulk path; ZERO game FEC bytes!).
    BulkCdn = 2,
    /// Verified interactive match gameplay UDP (eligible for game relay + adaptive FEC).
    MatchUdp = 3,
    /// In-game voice chat UDP (low-latency route, separate budget, no default match FEC).
    VoiceUdp = 4,
    /// Launcher, login, store, and matchmaking TCP traffic (ordinary proxy/direct route).
    LoginStoreTcp = 5,
    /// Unclassified traffic following existing user policy.
    DefaultPolicy = 6,
}

impl GameTrafficClass {
    /// Returns `true` iff this traffic class is allowed to consume game FEC / redundancy bytes.
    pub const fn allows_game_fec(self) -> bool {
        matches!(self, Self::MatchUdp)
    }
}

/// Built-in authoritative Bulk CDN & patch-download host suffixes excluded BEFORE
/// process-name / game-profile rules so downloads NEVER incur game FEC bytes.
pub const BULK_CDN_HOST_SUFFIXES: &[&str] = &[
    // Steam / Valve
    "steamcontent.com",
    "steamstatic.com",
    "dl.steam.clngaa.com",
    "dl.steam.ksyna.com",
    "cdn.cloudflare.steamstatic.com",
    "cdn.akamai.steamstatic.com",
    "cdn.fastly.steamstatic.com",
    "steampipe.akamaized.net",
    "steamcdn-a.akamaihd.net",
    "st.dl.eccdnx.com",
    "st.dl.bscstorage.net",
    "xz.pphimalayanrt.com",
    // Epic Games
    "download.epicgames.com",
    "download2.epicgames.com",
    "download3.epicgames.com",
    "download4.epicgames.com",
    "fastly-download.epicgames.com",
    "cloudflare.epicgamescdn.com",
    "epicgamescdn.com",
    "epicgames-download1.akamaized.net",
    "egdownload.fastly-edge.com",
    // Blizzard / Battle.net
    "level3.blizzard.com",
    "cdn.blz-contentstack.com",
    "blzddist1-a.akamaihd.net",
    "blzddist2-a.akamaihd.net",
    "blzddist3-a.akamaihd.net",
    "blzddistkr1-a.akamaihd.net",
    // Riot Games
    "riotcdn.net",
    "l3cdn.riotgames.com",
    "dyn.riotcdn.net",
    // Console & Publisher Patch CDNs
    "dl.playstation.net",
    "gst.prod.dl.playstation.net",
    "assets1.xboxlive.com",
    "assets2.xboxlive.com",
    "xvcf1.xboxlive.com",
    "xvcf2.xboxlive.com",
    "atum.hac.lp1.d4c.nintendo.net",
    "origin-a.akamaihd.net",
    "ssl-lvlt.cdn.ea.com",
    "ubistatic3-a.akamaihd.net",
    "autopatchhk.yuanshen.com",
    "autopatchcn.yuanshen.com",
    "autopatchos.hoyoverse.com",
];

/// Host label prefixes / markers identifying bulk patch download shards (e.g. `blzddist*`, `riotcdn*`).
pub const BULK_CDN_HOST_MARKERS: &[&str] = &["blzddist", "riotcdn", "steamcontent", "epicgamescdn"];

/// Returns `true` if `host` matches a known game-patch / CDN download endpoint that MUST
/// bypass game FEC and route over ordinary bulk transport.
pub fn is_bulk_cdn_host(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    for suffix in BULK_CDN_HOST_SUFFIXES {
        if norm == *suffix
            || (norm.len() > suffix.len()
                && norm.ends_with(suffix)
                && norm.as_bytes()[norm.len() - suffix.len() - 1] == b'.')
        {
            return true;
        }
    }
    // Check dot-separated DNS labels for shard patterns like `blzddist4-a.akamaihd.net`
    // or `valorant.secure.dyn.riotcdn.net`, plus Epic CDN download subdomains.
    for label in norm.split('.') {
        for marker in BULK_CDN_HOST_MARKERS {
            if label.starts_with(marker) {
                return true;
            }
        }
    }
    if norm.ends_with(".epicgames.com")
        && (norm.contains("download") || norm.contains("cdn") || norm.contains("patch"))
    {
        return true;
    }
    false
}

/// Flow attributes supplied to [`classify_game_traffic`].
#[derive(Debug, Clone, Default)]
pub struct TrafficClassifyInput<'a> {
    pub is_daemon_or_overlay: bool,
    pub is_udp: bool,
    pub dst_host: Option<&'a str>,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub process_name: Option<&'a str>,
    pub matched_game_server_cidr: bool,
    pub matched_voice_port_or_host: bool,
    pub matched_game_profile: bool,
}

/// Classify a flow strictly in priority order:
/// `DaemonBypass` > `BulkCdn` > `MatchUdp` > `VoiceUdp` > `LoginStoreTcp` > `DefaultPolicy`.
pub fn classify_game_traffic(input: &TrafficClassifyInput<'_>) -> GameTrafficClass {
    if input.is_daemon_or_overlay {
        return GameTrafficClass::DaemonBypass;
    }
    if input.dst_host.is_some_and(is_bulk_cdn_host) {
        return GameTrafficClass::BulkCdn;
    }
    if input.is_udp {
        if input.matched_game_server_cidr {
            return GameTrafficClass::MatchUdp;
        }
        if input.matched_voice_port_or_host {
            return GameTrafficClass::VoiceUdp;
        }
        if input.matched_game_profile {
            return GameTrafficClass::MatchUdp;
        }
    } else if input.matched_game_profile || input.matched_game_server_cidr {
        return GameTrafficClass::LoginStoreTcp;
    }
    GameTrafficClass::DefaultPolicy
}

/// Per-mapping redundancy bandwidth budget guard.
///
/// If a flow classified as interactive sustains bulk download/upload throughput above
/// `max_bytes_per_sec` for `sustained_windows` consecutive 1-second windows, this guard
/// suppresses redundant/FEC copies FIRST while preserving the active UDP mapping so
/// live sessions never drop or change public `IP:port`.
#[derive(Debug, Clone)]
pub struct RedundancyBudgetGuard {
    max_bytes_per_sec: u64,
    sustained_windows: u8,
    cooldown_windows: u8,
    window_start_ms: Option<u64>,
    window_bytes: u64,
    over_budget_streak: u8,
    under_half_streak: u8,
    redundancy_suppressed: bool,
}

impl RedundancyBudgetGuard {
    /// Create a guard with byte/s budget (default recommended interactive ceiling: `256 KiB/s`).
    pub fn new(max_bytes_per_sec: u64) -> Self {
        Self {
            max_bytes_per_sec: max_bytes_per_sec.max(16 * 1024),
            sustained_windows: 2,
            cooldown_windows: 5,
            window_start_ms: None,
            window_bytes: 0,
            over_budget_streak: 0,
            under_half_streak: 0,
            redundancy_suppressed: false,
        }
    }

    pub fn is_redundancy_suppressed(&self) -> bool {
        self.redundancy_suppressed
    }

    /// Record `payload_bytes` observed at `now_ms` and return `true` if redundant/FEC copies
    /// are permitted for this mapping (`false` means emit primary packet ONLY).
    pub fn observe_and_allow_redundancy(&mut self, now_ms: u64, payload_bytes: usize) -> bool {
        let start = *self.window_start_ms.get_or_insert(now_ms);
        if now_ms.saturating_sub(start) >= 1_000 {
            if self.window_bytes > self.max_bytes_per_sec {
                self.over_budget_streak = self.over_budget_streak.saturating_add(1);
                self.under_half_streak = 0;
                if self.over_budget_streak >= self.sustained_windows {
                    self.redundancy_suppressed = true;
                }
            } else if self.window_bytes <= self.max_bytes_per_sec / 2 {
                self.under_half_streak = self.under_half_streak.saturating_add(1);
                self.over_budget_streak = 0;
                if self.under_half_streak >= self.cooldown_windows {
                    self.redundancy_suppressed = false;
                }
            } else {
                self.over_budget_streak = 0;
                self.under_half_streak = 0;
            }
            self.window_start_ms = Some(now_ms);
            self.window_bytes = 0;
        }
        self.window_bytes = self.window_bytes.saturating_add(payload_bytes as u64);
        // Immediate fast-trip if a single 1 s window explodes past 2x budget (e.g. sudden CDN download).
        if self.window_bytes > self.max_bytes_per_sec.saturating_mul(2) {
            self.redundancy_suppressed = true;
        }
        !self.redundancy_suppressed
    }
}

impl Default for RedundancyBudgetGuard {
    fn default() -> Self {
        Self::new(256 * 1024)
    }
}

// ────────────────────────────────────────────────────────────────────────────
// 3. Anti-Double-Duplication Guard & Encapsulation MTU Budget Calculator
// ────────────────────────────────────────────────────────────────────────────

/// HarborFabric WireGuard overlay multipath mode (mirrors `tunnel-core` without coupling crates).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlayMultipathPolicy {
    #[default]
    SinglePath,
    ActiveStandby,
    Redundant,
    Aggregate,
}

/// Validated, non-double-duplicating pairing between overlay multipath and game-layer FEC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveMultipathPairing {
    pub overlay_mode: OverlayMultipathPolicy,
    pub game_fec_policy: GameFecPolicy,
    pub adjusted: bool,
    pub reason: Option<String>,
}

/// Enforce mutually exclusive overlay/game redundancy pairing:
/// - Rejects `OverlayMultipathPolicy::Aggregate` for live game sessions (counter-ordered reorder
///   buffers induce head-of-line delay).
/// - `OverlayMultipathPolicy::Redundant` => forces `GameFecPolicy::Off` (prevents 4x duplication).
/// - `GameFecPolicy::DualPathRace` => forces `OverlayMultipathPolicy::ActiveStandby` (pinned legs).
pub fn resolve_effective_multipath_pairing(
    requested_overlay: OverlayMultipathPolicy,
    requested_game: GameFecPolicy,
) -> Result<EffectiveMultipathPairing> {
    requested_game.validate()?;
    match requested_overlay {
        OverlayMultipathPolicy::Aggregate => {
            bail!(
                "OverlayMultipathPolicy::Aggregate is forbidden for live game sessions (reorder buffer introduces head-of-line latency)"
            );
        }
        OverlayMultipathPolicy::Redundant => {
            if requested_game != GameFecPolicy::Off {
                Ok(EffectiveMultipathPairing {
                    overlay_mode: OverlayMultipathPolicy::Redundant,
                    game_fec_policy: GameFecPolicy::Off,
                    adjusted: true,
                    reason: Some(
                        "Overlay Redundant already duplicates transport frames; disabling game-layer FEC to prevent 4x double duplication"
                            .to_string(),
                    ),
                })
            } else {
                Ok(EffectiveMultipathPairing {
                    overlay_mode: OverlayMultipathPolicy::Redundant,
                    game_fec_policy: GameFecPolicy::Off,
                    adjusted: false,
                    reason: None,
                })
            }
        }
        other => {
            if requested_game == GameFecPolicy::DualPathRace {
                let adjusted = other != OverlayMultipathPolicy::ActiveStandby;
                Ok(EffectiveMultipathPairing {
                    overlay_mode: OverlayMultipathPolicy::ActiveStandby,
                    game_fec_policy: GameFecPolicy::DualPathRace,
                    adjusted,
                    reason: adjusted.then(|| {
                        "Game DualPathRace requires pinned ActiveStandby overlay legs rather than SinglePath"
                            .to_string()
                    }),
                })
            } else {
                Ok(EffectiveMultipathPairing {
                    overlay_mode: other,
                    game_fec_policy: requested_game,
                    adjusted: false,
                    reason: None,
                })
            }
        }
    }
}

/// Compute the exact fragmentation-safe maximum raw game UDP payload size (bytes) across
/// ALL supported wire formats (Registered, `InlineAddr` IPv4 `+7 B`, `InlineAddr` IPv6 `+19 B`,
/// `XorParity` `+2 B`, and `RsData`/`RsParity` `+6 B` shard framing) for a given `path_mtu`.
pub fn compute_game_max_payload_for_path_mtu(
    path_mtu: usize,
    tun_mtu: u16,
    outer_ipv6: bool,
    inner_ipv6: bool,
    extra_overhead_bytes: usize,
) -> Result<usize> {
    if tun_mtu < 576 {
        bail!("tun_mtu {tun_mtu} is below IPv4 minimum 576");
    }
    let outer_ip_udp_wg: usize = if outer_ipv6 { 40 + 8 + 32 } else { 20 + 8 + 32 };
    let inner_ip_udp: usize = if inner_ipv6 { 40 + 8 } else { 20 + 8 };
    // Always reserve worst-case app framing (`27 + 19 + 6 = 52 B`) so Inline IPv6 + RS
    // never fragments even when switching destinations or escalating FEC mid-session.
    let app_overhead = GAME_UDP_WORST_CASE_OVERHEAD;
    let total_underlay_overhead = outer_ip_udp_wg
        .saturating_add(inner_ip_udp)
        .saturating_add(app_overhead)
        .saturating_add(extra_overhead_bytes);

    let tun_payload_cap = (tun_mtu as usize).saturating_sub(inner_ip_udp);
    let underlay_payload_cap = path_mtu.saturating_sub(total_underlay_overhead);
    let max_payload = tun_payload_cap
        .min(underlay_payload_cap)
        .min(MAX_GAME_FEC_PAYLOAD);
    if max_payload < 64 {
        bail!(
            "computed max game UDP payload {max_payload} is too small (path_mtu={path_mtu}, tun_mtu={tun_mtu}, extra_overhead={extra_overhead_bytes})"
        );
    }
    Ok(max_payload)
}

/// Compute the exact fragmentation-safe maximum raw game UDP payload size (bytes) over
/// [`STANDARD_UNDERLAY_MTU`] (`1500 B`) avoiding outer underlay fragmentation AND inner TUN
/// truncation across ALL supported wire formats (including `InlineAddr` IPv6 `+19 B` and
/// 6-byte RS shard framing):
///
/// With the recommended `DEFAULT_GAME_TUN_MTU = 1360`, worst-case IPv6-over-IPv6 WireGuard:
/// - Outer IPv6 (40) + UDP (8) + WG (32) = 80 B
/// - Inner IPv6 (40) + UDP (8) = 48 B
/// - Session (8) + Dest ID (2) + Inline IPv6 (19) + MHG1 (17) + RS shard hdr (6) = 52 B
/// - Total encapsulation overhead = 180 B -> `1500 - 180 = 1320 B`, TUN payload = `1360 - 48 = 1312 B`
/// - Result = `1312` bytes (also fits 1492 B PPPoE with 0 fragmentation!).
pub fn compute_game_max_payload(
    tun_mtu: u16,
    outer_ipv6: bool,
    inner_ipv6: bool,
    extra_overhead_bytes: usize,
) -> Result<usize> {
    compute_game_max_payload_for_path_mtu(
        STANDARD_UNDERLAY_MTU,
        tun_mtu,
        outer_ipv6,
        inner_ipv6,
        extra_overhead_bytes,
    )
}

// ────────────────────────────────────────────────────────────────────────────
// 4. Wire Protocol (`MHGS1` Control + 27-byte Minimal UDP Data-Plane)
// ────────────────────────────────────────────────────────────────────────────

/// Control-plane open-session request (`OPEN_GAME_V1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenGameV1 {
    pub version: u8,
    pub credential_revision: u64,
    pub user_token: [u8; 32],
    /// Client device identifier included in the RFC 4787 mapping pool key.
    pub device_id: String,
    /// Target Exit node ID (empty string means use this Exit node if permitted).
    pub requested_exit: String,
    /// Stable local UDP socket identity key (NEVER includes remote destination!).
    pub mapping_id: u64,
    /// Address family of the persistent Exit UDP socket (`false` = IPv4, `true` = IPv6).
    pub addr_family_v6: bool,
    /// Optional initial remote destination to pre-register as `dst_id = 1`.
    pub initial_destination: Option<SocketAddr>,
    /// Requested capability flags (`GAME_FEAT_*`).
    pub requested_features: u16,
    /// Requested maximum raw UDP payload size (`0` = server negotiated default).
    pub requested_max_payload: u16,
}

impl OpenGameV1 {
    pub fn validate(&self) -> Result<()> {
        if self.version != MHGS_VERSION {
            bail!("unsupported OpenGameV1 version {}", self.version);
        }
        if self.device_id.is_empty() || self.device_id.len() > MAX_DEVICE_ID_LEN {
            bail!(
                "OpenGameV1 device_id length must be 1..={MAX_DEVICE_ID_LEN}, got {}",
                self.device_id.len()
            );
        }
        if self.requested_exit.len() > MAX_EXIT_ID_LEN {
            bail!(
                "OpenGameV1 requested_exit length exceeds {MAX_EXIT_ID_LEN}: {}",
                self.requested_exit.len()
            );
        }
        if self.requested_max_payload > MAX_GAME_FEC_PAYLOAD as u16 {
            bail!(
                "OpenGameV1 requested_max_payload {} exceeds MAX_GAME_FEC_PAYLOAD ({MAX_GAME_FEC_PAYLOAD})",
                self.requested_max_payload
            );
        }
        Ok(())
    }
}

/// Control-plane session acceptance/rejection response (`GAME_ACCEPT_V1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameAcceptV1 {
    pub status: u8,
    pub session_id: u64,
    pub relay_udp_port: u16,
    pub destination_id: u16,
    pub max_payload: u16,
    pub idle_timeout_secs: u16,
    pub accepted_features: u16,
    /// Ephemeral/public Exit UDP port bound to the persistent mapping socket.
    pub public_bind_port: u16,
    pub message: String,
}

impl GameAcceptV1 {
    pub fn err(status: u8, message: impl Into<String>) -> Self {
        let mut msg = message.into();
        if msg.len() > MAX_ACCEPT_MSG_LEN {
            msg.truncate(MAX_ACCEPT_MSG_LEN);
        }
        Self {
            status,
            session_id: 0,
            relay_udp_port: 0,
            destination_id: 0,
            max_payload: 0,
            idle_timeout_secs: 0,
            accepted_features: 0,
            public_bind_port: 0,
            message: msg,
        }
    }

    pub fn is_ok(&self) -> bool {
        self.status == GAME_STATUS_OK
    }
}

/// Control-plane destination registration (`REGISTER_DEST_V1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterDestV1 {
    pub session_id: u64,
    /// `0` requests server allocation; `1..=u16::MAX` requests a specific short ID.
    pub dst_id: u16,
    pub destination: SocketAddr,
}

/// Compact integer-encoded receiver/probe telemetry window sent over `MHGS1` to drive
/// the relay's downlink [`AdaptiveFecController`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownlinkTelemetryV1 {
    /// Measured downlink loss in basis points (`0..=10_000` => `0.00%..=100.00%`).
    pub loss_bps: u16,
    pub burst_loss_detected: bool,
    pub pps: u16,
    /// RTT inflation above baseline in tenths of a millisecond (`250` => `25.0 ms`).
    pub rtt_inflation_tenths_ms: u16,
    pub has_independent_second_path: bool,
}

impl DownlinkTelemetryV1 {
    pub fn from_sample(sample: AdaptiveWindowSample) -> Self {
        let loss_pct = if sample.loss_pct.is_finite() {
            sample.loss_pct.clamp(0.0, 100.0)
        } else {
            0.0
        };
        let pps = if sample.pps.is_finite() {
            sample.pps.clamp(0.0, u16::MAX as f64).round() as u16
        } else {
            0
        };
        let rtt_inf = if sample.rtt_inflation_ms.is_finite() {
            (sample.rtt_inflation_ms.max(0.0) * 10.0)
                .clamp(0.0, u16::MAX as f64)
                .round() as u16
        } else {
            0
        };
        Self {
            loss_bps: (loss_pct * 100.0).round() as u16,
            burst_loss_detected: sample.burst_loss_detected,
            pps,
            rtt_inflation_tenths_ms: rtt_inf,
            has_independent_second_path: sample.has_independent_second_path,
        }
    }

    pub fn to_sample(self) -> AdaptiveWindowSample {
        AdaptiveWindowSample {
            loss_pct: (self.loss_bps.min(10_000) as f64) / 100.0,
            burst_loss_detected: self.burst_loss_detected,
            pps: self.pps as f64,
            rtt_inflation_ms: (self.rtt_inflation_tenths_ms as f64) / 10.0,
            has_independent_second_path: self.has_independent_second_path,
        }
    }
}

/// Versioned `MHGS1` control-plane message envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GameControlMsg {
    OpenGame(OpenGameV1),
    GameAccept(GameAcceptV1),
    RegisterDest(RegisterDestV1),
    RegisterDestAck {
        session_id: u64,
        dst_id: u16,
        status: u8,
    },
    CloseSession {
        session_id: u64,
        reason: u8,
    },
    SetDownlinkFec {
        session_id: u64,
        policy: GameFecPolicy,
    },
    /// Register or clear an authenticated secondary transit peer endpoint for downlink `DualPathRace`.
    /// Passing `backup_peer: None` registers the datagram's own authenticated sender `SocketAddr`.
    RegisterBackupPeer {
        session_id: u64,
        backup_peer: Option<SocketAddr>,
    },
    /// Feed receiver/probe downlink link telemetry into the session's `AdaptiveFecController`.
    DownlinkTelemetry {
        session_id: u64,
        telemetry: DownlinkTelemetryV1,
    },
}

fn encode_opt_sockaddr(addr: Option<SocketAddr>, out: &mut Vec<u8>) {
    match addr {
        None => out.push(0),
        Some(SocketAddr::V4(v4)) => {
            out.push(1);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        Some(SocketAddr::V6(v6)) => {
            out.push(2);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
}

fn decode_opt_sockaddr(buf: &[u8]) -> Result<(Option<SocketAddr>, usize)> {
    if buf.is_empty() {
        bail!("truncated SocketAddr tag");
    }
    match buf[0] {
        0 => Ok((None, 1)),
        1 => {
            if buf.len() < 7 {
                bail!("truncated IPv4 SocketAddr");
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((Some(SocketAddr::new(IpAddr::V4(ip), port)), 7))
        }
        2 => {
            if buf.len() < 19 {
                bail!("truncated IPv6 SocketAddr");
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port)), 19))
        }
        other => bail!("invalid SocketAddr tag {other}"),
    }
}

impl GameControlMsg {
    /// Encode to compact, strictly bounded binary `MHGS1` wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(96);
        out.extend_from_slice(&MHGS_CONTROL_MAGIC);
        out.push(MHGS_VERSION);
        match self {
            Self::OpenGame(req) => {
                req.validate()?;
                out.push(CTRL_TYPE_OPEN_GAME);
                out.push(req.version);
                out.extend_from_slice(&req.credential_revision.to_be_bytes());
                out.extend_from_slice(&req.user_token);
                out.push(req.device_id.len() as u8);
                out.extend_from_slice(req.device_id.as_bytes());
                out.push(req.requested_exit.len() as u8);
                out.extend_from_slice(req.requested_exit.as_bytes());
                out.extend_from_slice(&req.mapping_id.to_be_bytes());
                out.push(u8::from(req.addr_family_v6));
                encode_opt_sockaddr(req.initial_destination, &mut out);
                out.extend_from_slice(&req.requested_features.to_be_bytes());
                out.extend_from_slice(&req.requested_max_payload.to_be_bytes());
            }
            Self::GameAccept(resp) => {
                let msg_bytes = resp.message.as_bytes();
                if msg_bytes.len() > MAX_ACCEPT_MSG_LEN {
                    bail!("GameAcceptV1 message exceeds {MAX_ACCEPT_MSG_LEN} bytes");
                }
                out.push(CTRL_TYPE_GAME_ACCEPT);
                out.push(resp.status);
                out.extend_from_slice(&resp.session_id.to_be_bytes());
                out.extend_from_slice(&resp.relay_udp_port.to_be_bytes());
                out.extend_from_slice(&resp.destination_id.to_be_bytes());
                out.extend_from_slice(&resp.max_payload.to_be_bytes());
                out.extend_from_slice(&resp.idle_timeout_secs.to_be_bytes());
                out.extend_from_slice(&resp.accepted_features.to_be_bytes());
                out.extend_from_slice(&resp.public_bind_port.to_be_bytes());
                out.extend_from_slice(&(msg_bytes.len() as u16).to_be_bytes());
                out.extend_from_slice(msg_bytes);
            }
            Self::RegisterDest(reg) => {
                if reg.session_id == 0 {
                    bail!("RegisterDestV1 session_id must be non-zero");
                }
                out.push(CTRL_TYPE_REGISTER_DEST);
                out.extend_from_slice(&reg.session_id.to_be_bytes());
                out.extend_from_slice(&reg.dst_id.to_be_bytes());
                encode_opt_sockaddr(Some(reg.destination), &mut out);
            }
            Self::RegisterDestAck {
                session_id,
                dst_id,
                status,
            } => {
                out.push(CTRL_TYPE_REGISTER_DEST_ACK);
                out.extend_from_slice(&session_id.to_be_bytes());
                out.extend_from_slice(&dst_id.to_be_bytes());
                out.push(*status);
            }
            Self::CloseSession { session_id, reason } => {
                out.push(CTRL_TYPE_CLOSE_SESSION);
                out.extend_from_slice(&session_id.to_be_bytes());
                out.push(*reason);
            }
            Self::SetDownlinkFec { session_id, policy } => {
                policy.validate()?;
                out.push(CTRL_TYPE_SET_DOWNLINK_FEC);
                out.extend_from_slice(&session_id.to_be_bytes());
                match *policy {
                    GameFecPolicy::Adaptive => {
                        out.push(0);
                        out.extend_from_slice(&0u16.to_be_bytes());
                    }
                    GameFecPolicy::Off => {
                        out.push(1);
                        out.extend_from_slice(&0u16.to_be_bytes());
                    }
                    GameFecPolicy::XorParity(k) => {
                        out.push(2);
                        out.extend_from_slice(&(k as u16).to_be_bytes());
                    }
                    GameFecPolicy::DualPathRace => {
                        out.push(3);
                        out.extend_from_slice(&0u16.to_be_bytes());
                    }
                    GameFecPolicy::StaggeredBurst { stagger_ms } => {
                        out.push(4);
                        out.extend_from_slice(&stagger_ms.to_be_bytes());
                    }
                    GameFecPolicy::RsParity { k, r } => {
                        out.push(5);
                        out.push(k);
                        out.push(r);
                    }
                }
            }
            Self::RegisterBackupPeer {
                session_id,
                backup_peer,
            } => {
                if *session_id == 0 {
                    bail!("RegisterBackupPeer session_id must be non-zero");
                }
                out.push(CTRL_TYPE_REGISTER_BACKUP_PEER);
                out.extend_from_slice(&session_id.to_be_bytes());
                encode_opt_sockaddr(*backup_peer, &mut out);
            }
            Self::DownlinkTelemetry {
                session_id,
                telemetry,
            } => {
                if *session_id == 0 {
                    bail!("DownlinkTelemetry session_id must be non-zero");
                }
                out.push(CTRL_TYPE_DOWNLINK_TELEMETRY);
                out.extend_from_slice(&session_id.to_be_bytes());
                out.extend_from_slice(&telemetry.loss_bps.min(10_000).to_be_bytes());
                out.push(u8::from(telemetry.burst_loss_detected));
                out.extend_from_slice(&telemetry.pps.to_be_bytes());
                out.extend_from_slice(&telemetry.rtt_inflation_tenths_ms.to_be_bytes());
                out.push(u8::from(telemetry.has_independent_second_path));
            }
        }
        Ok(out)
    }

    /// Parse and strictly validate a `MHGS1` control message.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 6 {
            bail!("MHGS1 control message too short: {}", buf.len());
        }
        if buf[0..4] != MHGS_CONTROL_MAGIC {
            bail!("invalid MHGS1 control magic");
        }
        if buf[4] != MHGS_VERSION {
            bail!("unsupported MHGS1 version {}", buf[4]);
        }
        let msg_type = buf[5];
        let mut cur = &buf[6..];

        match msg_type {
            CTRL_TYPE_OPEN_GAME => {
                if cur.len() < 1 + 8 + 32 + 1 {
                    bail!("truncated OpenGameV1");
                }
                let version = cur[0];
                let credential_revision = u64::from_be_bytes(cur[1..9].try_into().unwrap());
                let mut user_token = [0u8; 32];
                user_token.copy_from_slice(&cur[9..41]);
                let dev_len = cur[41] as usize;
                cur = &cur[42..];
                if dev_len == 0 || dev_len > MAX_DEVICE_ID_LEN || cur.len() < dev_len + 1 {
                    bail!("invalid OpenGameV1 device_id length {dev_len}");
                }
                let device_id = std::str::from_utf8(&cur[..dev_len])
                    .map_err(|_| anyhow!("invalid UTF-8 OpenGameV1 device_id"))?
                    .to_string();
                let exit_len = cur[dev_len] as usize;
                cur = &cur[dev_len + 1..];
                if exit_len > MAX_EXIT_ID_LEN || cur.len() < exit_len + 8 + 1 {
                    bail!("invalid OpenGameV1 requested_exit length {exit_len}");
                }
                let requested_exit = std::str::from_utf8(&cur[..exit_len])
                    .map_err(|_| anyhow!("invalid UTF-8 OpenGameV1 requested_exit"))?
                    .to_string();
                cur = &cur[exit_len..];
                let mapping_id = u64::from_be_bytes(cur[0..8].try_into().unwrap());
                let addr_family_v6 = match cur[8] {
                    0 => false,
                    1 => true,
                    other => bail!("invalid OpenGameV1 addr_family_v6 byte {other}"),
                };
                cur = &cur[9..];
                let (initial_destination, consumed) = decode_opt_sockaddr(cur)?;
                cur = &cur[consumed..];
                if cur.len() != 4 {
                    bail!("OpenGameV1 trailing/truncated fields ({} bytes)", cur.len());
                }
                let requested_features = u16::from_be_bytes([cur[0], cur[1]]);
                let requested_max_payload = u16::from_be_bytes([cur[2], cur[3]]);
                let req = OpenGameV1 {
                    version,
                    credential_revision,
                    user_token,
                    device_id,
                    requested_exit,
                    mapping_id,
                    addr_family_v6,
                    initial_destination,
                    requested_features,
                    requested_max_payload,
                };
                req.validate()?;
                Ok(Self::OpenGame(req))
            }
            CTRL_TYPE_GAME_ACCEPT => {
                if cur.len() < 1 + 8 + 2 * 6 + 2 {
                    bail!("truncated GameAcceptV1");
                }
                let status = cur[0];
                let session_id = u64::from_be_bytes(cur[1..9].try_into().unwrap());
                let relay_udp_port = u16::from_be_bytes([cur[9], cur[10]]);
                let destination_id = u16::from_be_bytes([cur[11], cur[12]]);
                let max_payload = u16::from_be_bytes([cur[13], cur[14]]);
                let idle_timeout_secs = u16::from_be_bytes([cur[15], cur[16]]);
                let accepted_features = u16::from_be_bytes([cur[17], cur[18]]);
                let public_bind_port = u16::from_be_bytes([cur[19], cur[20]]);
                let msg_len = u16::from_be_bytes([cur[21], cur[22]]) as usize;
                cur = &cur[23..];
                if msg_len > MAX_ACCEPT_MSG_LEN || cur.len() != msg_len {
                    bail!("invalid GameAcceptV1 message length {msg_len}");
                }
                let message = std::str::from_utf8(cur)
                    .map_err(|_| anyhow!("invalid UTF-8 GameAcceptV1 message"))?
                    .to_string();
                Ok(Self::GameAccept(GameAcceptV1 {
                    status,
                    session_id,
                    relay_udp_port,
                    destination_id,
                    max_payload,
                    idle_timeout_secs,
                    accepted_features,
                    public_bind_port,
                    message,
                }))
            }
            CTRL_TYPE_REGISTER_DEST => {
                if cur.len() < 10 {
                    bail!("truncated RegisterDestV1");
                }
                let session_id = u64::from_be_bytes(cur[0..8].try_into().unwrap());
                if session_id == 0 {
                    bail!("RegisterDestV1 session_id must be non-zero");
                }
                let dst_id = u16::from_be_bytes([cur[8], cur[9]]);
                let (dest_opt, consumed) = decode_opt_sockaddr(&cur[10..])?;
                if 10 + consumed != cur.len() {
                    bail!("RegisterDestV1 trailing bytes");
                }
                let destination =
                    dest_opt.ok_or_else(|| anyhow!("RegisterDestV1 missing destination"))?;
                Ok(Self::RegisterDest(RegisterDestV1 {
                    session_id,
                    dst_id,
                    destination,
                }))
            }
            CTRL_TYPE_REGISTER_DEST_ACK => {
                if cur.len() != 11 {
                    bail!("invalid RegisterDestAck length {}", cur.len());
                }
                Ok(Self::RegisterDestAck {
                    session_id: u64::from_be_bytes(cur[0..8].try_into().unwrap()),
                    dst_id: u16::from_be_bytes([cur[8], cur[9]]),
                    status: cur[10],
                })
            }
            CTRL_TYPE_CLOSE_SESSION => {
                if cur.len() != 9 {
                    bail!("invalid CloseSession length {}", cur.len());
                }
                Ok(Self::CloseSession {
                    session_id: u64::from_be_bytes(cur[0..8].try_into().unwrap()),
                    reason: cur[8],
                })
            }
            CTRL_TYPE_SET_DOWNLINK_FEC => {
                if cur.len() != 11 {
                    bail!("invalid SetDownlinkFec length {}", cur.len());
                }
                let session_id = u64::from_be_bytes(cur[0..8].try_into().unwrap());
                let kind = cur[8];
                let param = u16::from_be_bytes([cur[9], cur[10]]);
                let policy = match kind {
                    0 => GameFecPolicy::Adaptive,
                    1 => GameFecPolicy::Off,
                    2 => GameFecPolicy::XorParity(
                        u8::try_from(param)
                            .map_err(|_| anyhow!("invalid XorParity k parameter {param}"))?,
                    ),
                    3 => GameFecPolicy::DualPathRace,
                    4 => GameFecPolicy::StaggeredBurst { stagger_ms: param },
                    5 => GameFecPolicy::RsParity {
                        k: cur[9],
                        r: cur[10],
                    },
                    other => bail!("unsupported SetDownlinkFec policy code {other}"),
                };
                policy.validate()?;
                Ok(Self::SetDownlinkFec { session_id, policy })
            }
            CTRL_TYPE_REGISTER_BACKUP_PEER => {
                if cur.len() < 9 {
                    bail!("truncated RegisterBackupPeer");
                }
                let session_id = u64::from_be_bytes(cur[0..8].try_into().unwrap());
                if session_id == 0 {
                    bail!("RegisterBackupPeer session_id must be non-zero");
                }
                let (backup_peer, consumed) = decode_opt_sockaddr(&cur[8..])?;
                if 8 + consumed != cur.len() {
                    bail!("RegisterBackupPeer trailing bytes");
                }
                Ok(Self::RegisterBackupPeer {
                    session_id,
                    backup_peer,
                })
            }
            CTRL_TYPE_DOWNLINK_TELEMETRY => {
                if cur.len() != 16 {
                    bail!("invalid DownlinkTelemetry length {}", cur.len());
                }
                let session_id = u64::from_be_bytes(cur[0..8].try_into().unwrap());
                if session_id == 0 {
                    bail!("DownlinkTelemetry session_id must be non-zero");
                }
                let loss_bps = u16::from_be_bytes([cur[8], cur[9]]);
                if loss_bps > 10_000 {
                    bail!("invalid DownlinkTelemetry loss_bps {loss_bps}");
                }
                let burst_loss_detected = match cur[10] {
                    0 => false,
                    1 => true,
                    other => bail!("invalid DownlinkTelemetry burst flag {other}"),
                };
                let pps = u16::from_be_bytes([cur[11], cur[12]]);
                let rtt_inflation_tenths_ms = u16::from_be_bytes([cur[13], cur[14]]);
                let has_independent_second_path = match cur[15] {
                    0 => false,
                    1 => true,
                    other => bail!("invalid DownlinkTelemetry second_path flag {other}"),
                };
                Ok(Self::DownlinkTelemetry {
                    session_id,
                    telemetry: DownlinkTelemetryV1 {
                        loss_bps,
                        burst_loss_detected,
                        pps,
                        rtt_inflation_tenths_ms,
                        has_independent_second_path,
                    },
                })
            }
            other => bail!("unsupported MHGS1 control message type {other}"),
        }
    }
}

/// Decoded payload body inside a native UDP game data-plane frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GameUdpFrameBody<'a> {
    /// Steady-state 27-byte overhead frame (`dst_id != 0`): `[session_id: 8B][dst_id: 2B][MHG1]`.
    Registered { dst_id: u16, mhg1: &'a [u8] },
    /// `dst_id == 0`, `sub_type == 1 | 2`: inline IPv4/IPv6 endpoint + `MHG1` frame
    /// (zero control-RTT stall on first packet; preserves unsolicited inbound remote `SocketAddr`).
    InlineAddr { addr: SocketAddr, mhg1: &'a [u8] },
    /// `dst_id == 0`, `sub_type == 3`: authenticated in-session UDP echo probe request.
    ProbeReq(GameUdpProbePacket),
    /// `dst_id == 0`, `sub_type == 4`: authenticated in-session UDP echo probe response.
    ProbeResp(GameUdpProbePacket),
    /// `dst_id == 0`, `sub_type == 5`: lightweight NAT / transit keepalive.
    Keepalive { seq: u32, timestamp_us: u64 },
    /// `dst_id == 0`, `sub_type == 6`: transparent L7 fragment of an oversized `MHGS1` frame.
    Fragment {
        frag_id: u16,
        frag_idx: u8,
        frag_total: u8,
        chunk: &'a [u8],
    },
}

/// Decoded native UDP data-plane datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedGameUdpFrame<'a> {
    pub session_id: u64,
    pub body: GameUdpFrameBody<'a>,
}

/// Zero-allocation steady-state UDP game frame encoder (`dst_id != 0`).
///
/// Produces `[session_id: u64 BE][dst_id: u16 BE][mhg1_frame]` (exact 27-byte overhead
/// when `mhg1_frame` carries the 17-byte `MHG1` header).
pub fn encode_game_udp_into(
    session_id: u64,
    dst_id: u16,
    mhg1_frame: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    if session_id == 0 {
        bail!("game UDP frame session_id must be non-zero");
    }
    if dst_id == 0 {
        bail!("steady-state encode_game_udp_into requires dst_id != 0; use inline/probe helpers for dst_id == 0");
    }
    if mhg1_frame.len() < GAME_FEC_HEADER_LEN {
        bail!("mhg1_frame shorter than GAME_FEC_HEADER_LEN");
    }
    out.clear();
    out.reserve(10 + mhg1_frame.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&dst_id.to_be_bytes());
    out.extend_from_slice(mhg1_frame);
    Ok(())
}

/// Allocating convenience wrapper around [`encode_game_udp_into`].
pub fn encode_game_udp_frame(
    session_id: u64,
    dst_id: u16,
    mhg1_frame: &[u8],
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(10 + mhg1_frame.len());
    encode_game_udp_into(session_id, dst_id, mhg1_frame, &mut out)?;
    Ok(out)
}

/// Zero-allocation inline-endpoint UDP game frame (`dst_id == 0`, `sub_type = 1|2`).
pub fn encode_game_udp_inline_into(
    session_id: u64,
    addr: SocketAddr,
    mhg1_frame: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    if session_id == 0 {
        bail!("game UDP frame session_id must be non-zero");
    }
    if mhg1_frame.len() < GAME_FEC_HEADER_LEN {
        bail!("mhg1_frame shorter than GAME_FEC_HEADER_LEN");
    }
    out.clear();
    out.reserve(30 + mhg1_frame.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    match addr {
        SocketAddr::V4(v4) => {
            out.push(GAME_UDP_SUBTYPE_INLINE_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(GAME_UDP_SUBTYPE_INLINE_IPV6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out.extend_from_slice(mhg1_frame);
    Ok(())
}

/// Allocating convenience wrapper around [`encode_game_udp_inline_into`].
pub fn encode_game_udp_inline(
    session_id: u64,
    addr: SocketAddr,
    mhg1_frame: &[u8],
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(30 + mhg1_frame.len());
    encode_game_udp_inline_into(session_id, addr, mhg1_frame, &mut out)?;
    Ok(out)
}

/// Encode an in-session UDP probe request or response (`dst_id == 0`, `sub_type = 3|4`).
pub fn encode_game_udp_probe_into(
    session_id: u64,
    is_response: bool,
    probe: &GameUdpProbePacket,
    out: &mut Vec<u8>,
) -> Result<()> {
    if session_id == 0 {
        bail!("game UDP probe session_id must be non-zero");
    }
    out.clear();
    out.reserve(11 + MHGP_PROBE_HEADER_LEN + probe.padding_len as usize);
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.push(if is_response {
        GAME_UDP_SUBTYPE_PROBE_RESP
    } else {
        GAME_UDP_SUBTYPE_PROBE_REQ
    });
    probe.encode_append(out)
}

/// Encode an in-session keepalive datagram (`dst_id == 0`, `sub_type = 5`).
pub fn encode_game_udp_keepalive_into(
    session_id: u64,
    seq: u32,
    timestamp_us: u64,
    out: &mut Vec<u8>,
) -> Result<()> {
    if session_id == 0 {
        bail!("game UDP keepalive session_id must be non-zero");
    }
    out.clear();
    out.reserve(23);
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.push(GAME_UDP_SUBTYPE_KEEPALIVE);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&timestamp_us.to_be_bytes());
    Ok(())
}

/// Decode a native UDP data-plane frame without copying the inner `MHG1` slice.
pub fn decode_game_udp_frame(buf: &[u8]) -> Result<DecodedGameUdpFrame<'_>> {
    if buf.len() < 11 {
        bail!("game UDP frame too short: {}", buf.len());
    }
    let session_id = u64::from_be_bytes(buf[0..8].try_into().unwrap());
    if session_id == 0 {
        bail!("game UDP frame session_id cannot be zero");
    }
    let dst_id = u16::from_be_bytes([buf[8], buf[9]]);
    if dst_id != 0 {
        let mhg1 = &buf[10..];
        if mhg1.len() < GAME_FEC_HEADER_LEN {
            bail!("registered game UDP frame truncated before MHG1 header");
        }
        return Ok(DecodedGameUdpFrame {
            session_id,
            body: GameUdpFrameBody::Registered { dst_id, mhg1 },
        });
    }

    let sub_type = buf[10];
    let rest = &buf[11..];
    match sub_type {
        GAME_UDP_SUBTYPE_INLINE_IPV4 => {
            if rest.len() < 6 + GAME_FEC_HEADER_LEN {
                bail!("truncated InlineIpv4 game UDP frame");
            }
            let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok(DecodedGameUdpFrame {
                session_id,
                body: GameUdpFrameBody::InlineAddr {
                    addr: SocketAddr::new(IpAddr::V4(ip), port),
                    mhg1: &rest[6..],
                },
            })
        }
        GAME_UDP_SUBTYPE_INLINE_IPV6 => {
            if rest.len() < 18 + GAME_FEC_HEADER_LEN {
                bail!("truncated InlineIpv6 game UDP frame");
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&rest[0..16]);
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok(DecodedGameUdpFrame {
                session_id,
                body: GameUdpFrameBody::InlineAddr {
                    addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port),
                    mhg1: &rest[18..],
                },
            })
        }
        GAME_UDP_SUBTYPE_PROBE_REQ => Ok(DecodedGameUdpFrame {
            session_id,
            body: GameUdpFrameBody::ProbeReq(GameUdpProbePacket::decode(rest)?),
        }),
        GAME_UDP_SUBTYPE_PROBE_RESP => Ok(DecodedGameUdpFrame {
            session_id,
            body: GameUdpFrameBody::ProbeResp(GameUdpProbePacket::decode(rest)?),
        }),
        GAME_UDP_SUBTYPE_KEEPALIVE => {
            if rest.len() != 12 {
                bail!("invalid Keepalive length {}", rest.len());
            }
            Ok(DecodedGameUdpFrame {
                session_id,
                body: GameUdpFrameBody::Keepalive {
                    seq: u32::from_be_bytes(rest[0..4].try_into().unwrap()),
                    timestamp_us: u64::from_be_bytes(rest[4..12].try_into().unwrap()),
                },
            })
        }
        GAME_UDP_SUBTYPE_FRAGMENT => {
            if rest.len() < 5 {
                bail!("truncated Fragment game UDP frame: {}", rest.len());
            }
            let frag_id = u16::from_be_bytes([rest[0], rest[1]]);
            let frag_idx = rest[2];
            let frag_total = rest[3];
            let chunk = &rest[4..];
            if !(2..=GAME_UDP_MAX_FRAGMENTS).contains(&frag_total) || frag_idx >= frag_total {
                bail!("invalid Fragment bounds idx={frag_idx} total={frag_total}");
            }
            Ok(DecodedGameUdpFrame {
                session_id,
                body: GameUdpFrameBody::Fragment {
                    frag_id,
                    frag_idx,
                    frag_total,
                    chunk,
                },
            })
        }
        other => bail!("unsupported game UDP dst_id=0 sub_type {other}"),
    }
}

/// Split an already-encoded `MHGS1` wire frame into `2..=GAME_UDP_MAX_FRAGMENTS` subtype-6
/// fragments when `wire_frame.len() > max_wire_bytes`.
///
/// Returns `None` on the common fast path (`wire_frame.len() <= max_wire_bytes`) with ZERO
/// allocation, or if the frame cannot be cleanly fragmented (missing 8-byte `session_id` or
/// exceeding [`GAME_UDP_MAX_REASSEMBLED_WIRE_BYTES`]).
pub fn encode_game_udp_fragments(
    wire_frame: &[u8],
    max_wire_bytes: usize,
    frag_id: u16,
) -> Option<Vec<Vec<u8>>> {
    if wire_frame.len() <= max_wire_bytes
        || wire_frame.len() < 8
        || wire_frame.len() > GAME_UDP_MAX_REASSEMBLED_WIRE_BYTES
        || max_wire_bytes <= GAME_UDP_FRAGMENT_HEADER_LEN
    {
        return None;
    }
    let session_id = u64::from_be_bytes(wire_frame[0..8].try_into().ok()?);
    if session_id == 0 {
        return None;
    }
    let max_chunk = max_wire_bytes - GAME_UDP_FRAGMENT_HEADER_LEN;
    let total = wire_frame.len().div_ceil(max_chunk);
    if total < 2 || total > GAME_UDP_MAX_FRAGMENTS as usize {
        return None;
    }
    // Balance chunk lengths evenly so both packets are comfortably below overlay MTU.
    let balanced_chunk = wire_frame.len().div_ceil(total);
    let mut out = Vec::with_capacity(total);
    for (idx, chunk) in wire_frame.chunks(balanced_chunk).enumerate() {
        let mut pkt = Vec::with_capacity(GAME_UDP_FRAGMENT_HEADER_LEN + chunk.len());
        pkt.extend_from_slice(&session_id.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.push(GAME_UDP_SUBTYPE_FRAGMENT);
        pkt.extend_from_slice(&frag_id.to_be_bytes());
        pkt.push(idx as u8);
        pkt.push(total as u8);
        pkt.extend_from_slice(chunk);
        out.push(pkt);
    }
    Some(out)
}

#[derive(Debug, Clone)]
struct FragmentReassemblySlot {
    frag_id: u16,
    frag_total: u8,
    received_mask: u8,
    total_bytes: usize,
    created_at: Instant,
    chunks: [Option<Vec<u8>>; GAME_UDP_MAX_FRAGMENTS as usize],
}

/// Bounded per-session L7 reassembler for [`GameUdpFrameBody::Fragment`] packets.
///
/// Enforces strict memory bounds (`MAX_INFLIGHT = 32`, `GAME_UDP_MAX_FRAGMENTS = 4`,
/// `GAME_UDP_MAX_REASSEMBLED_WIRE_BYTES = 2048`, `TTL = 500 ms`) so malformed or spoofed
/// fragments can never exhaust memory.
#[derive(Debug, Default)]
pub struct GameUdpFragmentReassembler {
    slots: VecDeque<FragmentReassemblySlot>,
}

impl GameUdpFragmentReassembler {
    const MAX_INFLIGHT: usize = 32;
    const SLOT_TTL: Duration = Duration::from_millis(500);

    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one verified `Fragment` belonging to this session. Returns `Some(full_wire_frame)`
    /// as soon as all `frag_total` chunks have arrived (idempotent on duplicate chunks).
    pub fn ingest(
        &mut self,
        frag_id: u16,
        frag_idx: u8,
        frag_total: u8,
        chunk: &[u8],
        now: Instant,
    ) -> Option<Vec<u8>> {
        if !(2..=GAME_UDP_MAX_FRAGMENTS).contains(&frag_total)
            || frag_idx >= frag_total
            || chunk.is_empty()
            || chunk.len() > GAME_UDP_MAX_REASSEMBLED_WIRE_BYTES
        {
            return None;
        }
        // Evict expired slots.
        while let Some(front) = self.slots.front() {
            if now.saturating_duration_since(front.created_at) >= Self::SLOT_TTL {
                self.slots.pop_front();
            } else {
                break;
            }
        }

        let pos = if let Some(idx) = self.slots.iter().position(|s| s.frag_id == frag_id) {
            if self.slots[idx].frag_total != frag_total {
                // Conflicting metadata for same frag_id -> drop stale slot cleanly.
                self.slots.remove(idx);
                return None;
            }
            idx
        } else {
            while self.slots.len() >= Self::MAX_INFLIGHT {
                self.slots.pop_front();
            }
            self.slots.push_back(FragmentReassemblySlot {
                frag_id,
                frag_total,
                received_mask: 0,
                total_bytes: 0,
                created_at: now,
                chunks: std::array::from_fn(|_| None),
            });
            self.slots.len() - 1
        };

        let slot = &mut self.slots[pos];
        let bit = 1u8 << frag_idx;
        if (slot.received_mask & bit) == 0 {
            let new_total = slot.total_bytes.saturating_add(chunk.len());
            if new_total > GAME_UDP_MAX_REASSEMBLED_WIRE_BYTES {
                self.slots.remove(pos);
                return None;
            }
            slot.chunks[frag_idx as usize] = Some(chunk.to_vec());
            slot.received_mask |= bit;
            slot.total_bytes = new_total;
        }

        let complete_mask = (1u8 << frag_total) - 1;
        if slot.received_mask == complete_mask {
            let done = self.slots.remove(pos)?;
            let mut full = Vec::with_capacity(done.total_bytes);
            for i in 0..(done.frag_total as usize) {
                if let Some(ref c) = done.chunks[i] {
                    full.extend_from_slice(c);
                }
            }
            return Some(full);
        }
        None
    }
}

// ────────────────────────────────────────────────────────────────────────────
// 5. Directional Adaptive FEC Controller & Bounded Staggered Send Queue
// ────────────────────────────────────────────────────────────────────────────

/// Clamp XOR group size `k` so a full group fits inside `deadline_ms` at observed packet rate `pps`.
///
/// The first group packet arrives at `t = 0`, and subsequent packets arrive every `1000 / pps` ms,
/// so at most `1 + floor(pps * deadline_ms / 1000)` packets arrive before the tail deadline.
pub fn effective_xor_k(pps: f64, deadline_ms: u64, desired_k: u8) -> u8 {
    let clamped_desired = desired_k.clamp(GAME_FEC_MIN_GROUP_SIZE, GAME_FEC_MAX_GROUP_SIZE);
    if !pps.is_finite() || pps <= 0.0 || deadline_ms == 0 {
        return clamped_desired;
    }
    let pkts_in_window = 1.0 + (pps * (deadline_ms as f64) / 1000.0).floor();
    let max_feasible = (pkts_in_window as u64).clamp(
        GAME_FEC_MIN_GROUP_SIZE as u64,
        GAME_FEC_MAX_GROUP_SIZE as u64,
    ) as u8;
    clamped_desired.min(max_feasible)
}

/// Per-second link telemetry sample fed into [`AdaptiveFecController`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct AdaptiveWindowSample {
    /// Measured raw primary packet loss percentage in `0.0..=100.0`.
    pub loss_pct: f64,
    /// True when consecutive/burst packet loss was observed in this window.
    pub burst_loss_detected: bool,
    /// Observed packet rate (packets/sec) for rate-aware `k` clamping.
    pub pps: f64,
    /// Queue / RTT inflation above baseline RTT in milliseconds.
    pub rtt_inflation_ms: f64,
    /// True when a healthy, independent second Entry path is available for `DualPathRace`.
    pub has_independent_second_path: bool,
}

/// Output decision emitted by [`AdaptiveFecController::observe_window`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptiveFecDecision {
    pub policy: GameFecPolicy,
    pub wire_mode: GameFecMode,
    pub request_route_switch: bool,
    pub congested: bool,
}

/// Directional adaptive FEC state machine (`1 s` windows, `3` degraded windows fast
/// escalation, `15` healthy windows slow de-escalation, congestion backoff):
/// - Tier 0 (`< 0.2%`): `Off`
/// - Tier 1 (`0.2..1.0%`): `XorParity(6)` (rate-clamped to fit 10 ms deadline)
/// - Tier 2 (`1.0..3.0%`): `RsParity(4, 2)` (surviving 2-packet bursts at 50% overhead)
/// - Tier 3 (`>= 3.0%` or burst): `DualPathRace` / `StaggeredBurst`
#[derive(Debug, Clone)]
pub struct AdaptiveFecController {
    current_tier: u8, // 0=Off, 1=XorParity(6), 2=RsParity(4,2), 3=Dual/Staggered
    degraded_streak: u8,
    healthy_streak: u8,
    congested_streak: u8,
    escalate_windows_required: u8,
    deescalate_windows_required: u8,
    rtt_inflation_threshold_ms: f64,
    deadline_ms: u64,
    stagger_ms: u16,
    last_pps: f64,
    last_has_second_path: bool,
    accepted_features: u16,
}

impl Default for AdaptiveFecController {
    fn default() -> Self {
        Self::new()
    }
}

impl AdaptiveFecController {
    pub fn new() -> Self {
        Self::with_capabilities(
            GAME_FEAT_XOR_FEC | GAME_FEAT_RS_FEC | GAME_FEAT_DUAL_PATH | GAME_FEAT_STAGGERED_BURST,
        )
    }

    /// Construct an adaptive FEC controller strictly gated by negotiated `accepted_features`
    /// (`GAME_FEAT_XOR_FEC`, `GAME_FEAT_RS_FEC`, `GAME_FEAT_DUAL_PATH`, `GAME_FEAT_STAGGERED_BURST`).
    pub fn with_capabilities(accepted_features: u16) -> Self {
        Self {
            current_tier: 0,
            degraded_streak: 0,
            healthy_streak: 0,
            congested_streak: 0,
            escalate_windows_required: DEFAULT_ADAPTIVE_ESCALATE_WINDOWS,
            deescalate_windows_required: DEFAULT_ADAPTIVE_DEESCALATE_WINDOWS,
            rtt_inflation_threshold_ms: DEFAULT_ADAPTIVE_RTT_INFLATION_MS,
            deadline_ms: DEFAULT_ADAPTIVE_DEADLINE_MS,
            stagger_ms: DEFAULT_STAGGER_MS,
            last_pps: 120.0,
            last_has_second_path: false,
            accepted_features,
        }
    }

    pub fn accepted_features(&self) -> u16 {
        self.accepted_features
    }

    pub fn set_capabilities(&mut self, accepted_features: u16) {
        self.accepted_features = accepted_features;
    }

    pub fn current_decision(&self) -> AdaptiveFecDecision {
        self.materialize(false, false)
    }

    /// Feed one 1-second directional measurement window and return the updated policy decision.
    pub fn observe_window(&mut self, sample: AdaptiveWindowSample) -> AdaptiveFecDecision {
        if sample.pps.is_finite() && sample.pps > 0.0 {
            self.last_pps = sample.pps;
        }
        self.last_has_second_path = sample.has_independent_second_path;

        // 1. Persistent queue / RTT inflation guard: do NOT pour duplicate traffic onto a
        //    congested uplink; step down redundancy and flag route switch!
        let rtt_inflated = sample.rtt_inflation_ms.is_finite()
            && sample.rtt_inflation_ms >= self.rtt_inflation_threshold_ms;
        if rtt_inflated {
            self.congested_streak = self.congested_streak.saturating_add(1);
            self.degraded_streak = 0;
            self.healthy_streak = 0;
            if self.congested_streak >= 2 {
                self.current_tier = self.current_tier.saturating_sub(1);
                return self.materialize(true, true);
            }
            return self.materialize(false, true);
        }
        self.congested_streak = 0;

        // 2. Target protection tier from directional loss / burst condition.
        let loss = if sample.loss_pct.is_finite() {
            sample.loss_pct.clamp(0.0, 100.0)
        } else {
            0.0
        };
        let target_tier: u8 = if loss >= 3.0 || sample.burst_loss_detected {
            3
        } else if loss >= 1.0 {
            2
        } else if loss >= 0.2 {
            1
        } else {
            0
        };

        // 3. Asymmetric hysteresis: fast escalation (3 windows), slow de-escalation (15 windows).
        if target_tier > self.current_tier {
            self.degraded_streak = self.degraded_streak.saturating_add(1);
            self.healthy_streak = 0;
            if self.degraded_streak >= self.escalate_windows_required {
                self.current_tier = target_tier;
                self.degraded_streak = 0;
            }
        } else if target_tier < self.current_tier {
            self.healthy_streak = self.healthy_streak.saturating_add(1);
            self.degraded_streak = 0;
            if self.healthy_streak >= self.deescalate_windows_required {
                self.current_tier = target_tier;
                self.healthy_streak = 0;
            }
        } else {
            self.degraded_streak = 0;
            self.healthy_streak = 0;
        }

        self.materialize(false, false)
    }

    fn materialize(&self, request_route_switch: bool, congested: bool) -> AdaptiveFecDecision {
        let allow_xor = (self.accepted_features & GAME_FEAT_XOR_FEC) != 0;
        let allow_rs = (self.accepted_features & GAME_FEAT_RS_FEC) != 0;
        let allow_dual = (self.accepted_features & GAME_FEAT_DUAL_PATH) != 0;
        let allow_stagger = (self.accepted_features & GAME_FEAT_STAGGERED_BURST) != 0;

        let (policy, wire_mode) = match self.current_tier {
            0 => (GameFecPolicy::Off, GameFecMode::Off),
            1 => {
                if allow_xor {
                    let k = effective_xor_k(self.last_pps, self.deadline_ms, 6);
                    (
                        GameFecPolicy::XorParity(k),
                        GameFecMode::XorParity { group_size: k },
                    )
                } else {
                    (GameFecPolicy::Off, GameFecMode::Off)
                }
            }
            2 => {
                let k = effective_xor_k(self.last_pps, self.deadline_ms, 4);
                if allow_rs {
                    (
                        GameFecPolicy::RsParity { k, r: 2 },
                        GameFecMode::RsParity { k, r: 2 },
                    )
                } else if allow_xor {
                    (
                        GameFecPolicy::XorParity(k),
                        GameFecMode::XorParity { group_size: k },
                    )
                } else {
                    (GameFecPolicy::Off, GameFecMode::Off)
                }
            }
            _ => {
                if self.last_has_second_path && allow_dual {
                    (GameFecPolicy::DualPathRace, GameFecMode::DualDuplicate)
                } else if allow_stagger {
                    (
                        GameFecPolicy::StaggeredBurst {
                            stagger_ms: self.stagger_ms,
                        },
                        GameFecMode::DualDuplicate,
                    )
                } else {
                    (GameFecPolicy::Off, GameFecMode::Off)
                }
            }
        };
        AdaptiveFecDecision {
            policy,
            wire_mode,
            request_route_switch,
            congested,
        }
    }
}

/// Paired independent uplink and downlink adaptive FEC controllers.
#[derive(Debug, Clone, Default)]
pub struct DirectionalAdaptiveFec {
    pub uplink: AdaptiveFecController,
    pub downlink: AdaptiveFecController,
}

/// One queued delayed secondary copy inside [`StaggeredSendQueue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaggeredPacket {
    pub due_at_ms: u64,
    pub expires_at_ms: u64,
    pub target: SocketAddr,
    pub data: Vec<u8>,
}

/// Bounded deadline queue for single-uplink staggered burst duplication (default `4 ms` stagger).
/// Drops expired copies automatically and enforces a strict capacity ceiling.
#[derive(Debug, Clone)]
pub struct StaggeredSendQueue {
    max_entries: usize,
    max_copy_age_ms: u64,
    queue: VecDeque<StaggeredPacket>,
    expired_dropped: u64,
    overflow_dropped: u64,
}

impl Default for StaggeredSendQueue {
    fn default() -> Self {
        Self::new(256, 25)
    }
}

impl StaggeredSendQueue {
    pub fn new(max_entries: usize, max_copy_age_ms: u64) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_copy_age_ms: max_copy_age_ms.max(1),
            queue: VecDeque::with_capacity(max_entries.min(256)),
            expired_dropped: 0,
            overflow_dropped: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Drop all pending staggered copies without transmitting (e.g. on reconnect-grace expiry).
    pub fn clear(&mut self) {
        self.queue.clear();
    }

    pub fn expired_dropped(&self) -> u64 {
        self.expired_dropped
    }

    pub fn overflow_dropped(&self) -> u64 {
        self.overflow_dropped
    }

    /// Schedule a staggered duplicate copy `stagger_ms` after `now_ms`.
    /// Returns `false` if dropped due to full capacity.
    pub fn enqueue(
        &mut self,
        now_ms: u64,
        stagger_ms: u16,
        target: SocketAddr,
        data: Vec<u8>,
    ) -> bool {
        // Evict already-expired entries first.
        while self
            .queue
            .front()
            .is_some_and(|front| now_ms > front.expires_at_ms)
        {
            self.queue.pop_front();
            self.expired_dropped = self.expired_dropped.saturating_add(1);
        }
        if self.queue.len() >= self.max_entries {
            self.overflow_dropped = self.overflow_dropped.saturating_add(1);
            return false;
        }
        let delay = stagger_ms as u64;
        let due_at_ms = now_ms.saturating_add(delay);
        let expires_at_ms = due_at_ms.saturating_add(self.max_copy_age_ms);
        self.queue.push_back(StaggeredPacket {
            due_at_ms,
            expires_at_ms,
            target,
            data,
        });
        true
    }

    /// Earliest scheduled transmission timestamp in milliseconds.
    pub fn next_due_ms(&self) -> Option<u64> {
        self.queue.iter().map(|e| e.due_at_ms).min()
    }

    /// Drain all entries due at `now_ms`, dropping expired entries cleanly.
    /// Returns `(emitted_count, expired_count)`.
    pub fn drain_due(
        &mut self,
        now_ms: u64,
        mut emit: impl FnMut(SocketAddr, Vec<u8>),
    ) -> (usize, usize) {
        let mut emitted = 0usize;
        let mut expired = 0usize;
        let mut remaining = VecDeque::with_capacity(self.queue.len());
        while let Some(item) = self.queue.pop_front() {
            if now_ms > item.expires_at_ms {
                expired += 1;
                self.expired_dropped = self.expired_dropped.saturating_add(1);
            } else if now_ms >= item.due_at_ms {
                emit(item.target, item.data);
                emitted += 1;
            } else {
                remaining.push_back(item);
            }
        }
        self.queue = remaining;
        (emitted, expired)
    }
}

// ────────────────────────────────────────────────────────────────────────────
// 6. Composite Game Route Scorer & Independent Entry × Exit Selector
// ────────────────────────────────────────────────────────────────────────────

/// Composite gaming route score (lower is better):
/// `score = rtt_ms + 2.5 * jitter_ms + 400.0 * (loss_pct.clamp(0.0, 100.0) / 100.0)`.
pub fn compute_game_route_score(rtt_ms: f64, jitter_ms: f64, loss_pct: f64) -> f64 {
    let rtt = if rtt_ms.is_finite() {
        rtt_ms.max(0.0)
    } else {
        10_000.0
    };
    let jitter = if jitter_ms.is_finite() {
        jitter_ms.max(0.0)
    } else {
        10_000.0
    };
    let loss_frac = if loss_pct.is_finite() {
        loss_pct.clamp(0.0, 100.0) / 100.0
    } else {
        1.0
    };
    rtt + 2.5 * jitter + 400.0 * loss_frac
}

/// Measured candidate Entry or Exit node for [`GameRouteSelector`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GameRouteCandidate {
    pub node_id: String,
    pub region: String,
    pub rtt_ms: f64,
    pub jitter_ms: f64,
    pub loss_pct: f64,
    pub healthy: bool,
    /// Optional carrier/ASN/provider group tag used to prefer an independent backup Entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier_group: Option<String>,
}

impl GameRouteCandidate {
    pub fn score(&self) -> f64 {
        compute_game_route_score(self.rtt_ms, self.jitter_ms, self.loss_pct)
    }
}

/// Selected independent Entry pair + pinned Match Exit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SelectedGameRoute {
    pub primary_entry_id: String,
    pub backup_entry_id: Option<String>,
    pub exit_node_id: String,
    pub primary_entry_score: f64,
    pub backup_entry_score: Option<f64>,
    pub exit_score: f64,
    pub match_pinned: bool,
}

/// Independent Entry × Exit route selector with hysteresis (`>= 5.0 ms` AND `>= 10%`
/// sustained improvement) and strict live-match Exit pinning (never switches Exit
/// mid-match while allowing hitless Entry failover).
#[derive(Debug, Clone)]
pub struct GameRouteSelector {
    min_improvement_ms: f64,
    min_improvement_ratio: f64,
    sustained_windows_required: u8,
    current_primary_entry: Option<String>,
    challenger_entry: Option<(String, u8)>,
    current_exit: Option<String>,
    challenger_exit: Option<(String, u8)>,
}

impl Default for GameRouteSelector {
    fn default() -> Self {
        Self::new()
    }
}

impl GameRouteSelector {
    pub fn new() -> Self {
        Self {
            min_improvement_ms: 5.0,
            min_improvement_ratio: 0.10,
            sustained_windows_required: 3,
            current_primary_entry: None,
            challenger_entry: None,
            current_exit: None,
            challenger_exit: None,
        }
    }

    pub fn current_primary_entry(&self) -> Option<&str> {
        self.current_primary_entry.as_deref()
    }

    pub fn current_exit(&self) -> Option<&str> {
        self.current_exit.as_deref()
    }

    fn meets_hysteresis(&self, current_score: f64, challenger_score: f64) -> bool {
        let diff = current_score - challenger_score;
        diff >= self.min_improvement_ms
            && current_score > 0.0
            && (diff / current_score) >= self.min_improvement_ratio
    }

    /// Evaluate candidates and return the selected independent Primary Entry, Warm Backup
    /// Entry, and Pinned Match Exit.
    pub fn select(
        &mut self,
        entry_pref: &GameAccelEntrySelection,
        exit_pref: &GameAccelExitSelection,
        entry_candidates: &[GameRouteCandidate],
        exit_candidates: &[GameRouteCandidate],
        in_active_match: bool,
    ) -> Result<SelectedGameRoute> {
        let (primary_entry, backup_entry) = self.select_entries(entry_pref, entry_candidates)?;
        let (exit_node, match_pinned) =
            self.select_exit(exit_pref, exit_candidates, in_active_match)?;

        Ok(SelectedGameRoute {
            primary_entry_id: primary_entry.node_id.clone(),
            backup_entry_id: backup_entry.as_ref().map(|c| c.node_id.clone()),
            exit_node_id: exit_node.node_id.clone(),
            primary_entry_score: primary_entry.score(),
            backup_entry_score: backup_entry.as_ref().map(GameRouteCandidate::score),
            exit_score: exit_node.score(),
            match_pinned,
        })
    }

    fn select_entries(
        &mut self,
        pref: &GameAccelEntrySelection,
        candidates: &[GameRouteCandidate],
    ) -> Result<(GameRouteCandidate, Option<GameRouteCandidate>)> {
        let mut healthy: Vec<&GameRouteCandidate> =
            candidates.iter().filter(|c| c.healthy).collect();
        if healthy.is_empty() {
            bail!("no healthy Game Entry candidates available");
        }
        healthy.sort_by(|a, b| a.score().total_cmp(&b.score()).then(a.node_id.cmp(&b.node_id)));

        // Manual primary override (falls back cleanly if offline/missing).
        let primary = if pref.mode == GameEntryMode::Manual
            && let Some(ref wanted) = pref.primary_entry_id
            && let Some(found) = healthy.iter().find(|c| c.node_id == *wanted)
        {
            self.current_primary_entry = Some(found.node_id.clone());
            self.challenger_entry = None;
            (*found).clone()
        } else {
            let best = healthy[0];
            match self
                .current_primary_entry
                .as_deref()
                .and_then(|cur| healthy.iter().find(|c| c.node_id == cur).copied())
            {
                None => {
                    // Initial selection or instant failover because previous primary is unhealthy!
                    self.current_primary_entry = Some(best.node_id.clone());
                    self.challenger_entry = None;
                    best.clone()
                }
                Some(current) => {
                    if best.node_id != current.node_id
                        && self.meets_hysteresis(current.score(), best.score())
                    {
                        let streak = match &self.challenger_entry {
                            Some((id, count)) if id == &best.node_id => count.saturating_add(1),
                            _ => 1,
                        };
                        if streak >= self.sustained_windows_required {
                            self.current_primary_entry = Some(best.node_id.clone());
                            self.challenger_entry = None;
                            best.clone()
                        } else {
                            self.challenger_entry = Some((best.node_id.clone(), streak));
                            current.clone()
                        }
                    } else {
                        self.challenger_entry = None;
                        current.clone()
                    }
                }
            }
        };

        // Select independent warm backup Entry.
        let backup = if pref.mode == GameEntryMode::Manual
            && let Some(ref wanted_backup) = pref.backup_entry_id
            && wanted_backup != &primary.node_id
            && let Some(found) = healthy.iter().find(|c| c.node_id == *wanted_backup)
        {
            Some((*found).clone())
        } else {
            // Prefer an Entry in a different carrier_group when available, else next-best score.
            let others: Vec<&GameRouteCandidate> = healthy
                .into_iter()
                .filter(|c| c.node_id != primary.node_id)
                .collect();
            if let Some(ref p_grp) = primary.carrier_group {
                others
                    .iter()
                    .find(|c| c.carrier_group.as_deref() != Some(p_grp.as_str()))
                    .or_else(|| others.first())
                    .map(|c| (*c).clone())
            } else {
                others.first().map(|c| (*c).clone())
            }
        };

        Ok((primary, backup))
    }

    fn select_exit(
        &mut self,
        pref: &GameAccelExitSelection,
        candidates: &[GameRouteCandidate],
        in_active_match: bool,
    ) -> Result<(GameRouteCandidate, bool)> {
        let healthy: Vec<&GameRouteCandidate> = candidates.iter().filter(|c| c.healthy).collect();
        if healthy.is_empty() {
            bail!("no healthy Game Exit candidates available");
        }

        // Strict live-match Exit pinning: NEVER switch Exit mid-match while current Exit is healthy!
        if in_active_match
            && pref.pin_during_match
            && let Some(cur_id) = self.current_exit.as_deref()
            && let Some(pinned) = healthy.iter().find(|c| c.node_id == cur_id)
        {
            self.challenger_exit = None;
            return Ok(((*pinned).clone(), true));
        }

        // Manual Exit node override.
        if pref.mode == GameExitMode::Manual
            && let Some(ref wanted) = pref.exit_node_id
            && let Some(found) = healthy.iter().find(|c| c.node_id == *wanted)
        {
            self.current_exit = Some(found.node_id.clone());
            self.challenger_exit = None;
            return Ok(((*found).clone(), in_active_match && pref.pin_during_match));
        }

        // Filter by requested exit_region when non-empty and not "auto".
        let region_norm = pref.exit_region.trim().to_ascii_lowercase();
        let mut pool: Vec<&GameRouteCandidate> =
            if !region_norm.is_empty() && region_norm != "auto" {
                let regional: Vec<&GameRouteCandidate> = healthy
                    .iter()
                    .copied()
                    .filter(|c| c.region.eq_ignore_ascii_case(&region_norm))
                    .collect();
                if regional.is_empty() {
                    healthy
                } else {
                    regional
                }
            } else {
                healthy
            };

        pool.sort_by(|a, b| a.score().total_cmp(&b.score()).then(a.node_id.cmp(&b.node_id)));
        let best = pool[0];

        let chosen = match self
            .current_exit
            .as_deref()
            .and_then(|cur| pool.iter().find(|c| c.node_id == cur).copied())
        {
            None => {
                self.current_exit = Some(best.node_id.clone());
                self.challenger_exit = None;
                best.clone()
            }
            Some(current) => {
                if best.node_id != current.node_id
                    && self.meets_hysteresis(current.score(), best.score())
                {
                    let streak = match &self.challenger_exit {
                        Some((id, count)) if id == &best.node_id => count.saturating_add(1),
                        _ => 1,
                    };
                    if streak >= self.sustained_windows_required {
                        self.current_exit = Some(best.node_id.clone());
                        self.challenger_exit = None;
                        best.clone()
                    } else {
                        self.challenger_exit = Some((best.node_id.clone(), streak));
                        current.clone()
                    }
                } else {
                    self.challenger_exit = None;
                    current.clone()
                }
            }
        };

        Ok((chosen, in_active_match && pref.pin_during_match))
    }
}

// ────────────────────────────────────────────────────────────────────────────
// 7. Native UDP Echo Probe (`MHGP`)
// ────────────────────────────────────────────────────────────────────────────

/// Lightweight native UDP echo probe packet (`MHGP`) measuring real UDP RTT,
/// RFC 3550 jitter, and loss % on the actual game transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameUdpProbePacket {
    pub is_response: bool,
    pub probe_id: u32,
    pub path_id: u16,
    pub seq: u32,
    pub send_timestamp_us: u64,
    pub padding_len: u16,
}

impl GameUdpProbePacket {
    pub fn request(
        probe_id: u32,
        path_id: u16,
        seq: u32,
        send_timestamp_us: u64,
        padding_len: u16,
    ) -> Self {
        Self {
            is_response: false,
            probe_id,
            path_id,
            seq,
            send_timestamp_us,
            padding_len,
        }
    }

    pub fn to_response(&self) -> Self {
        Self {
            is_response: true,
            probe_id: self.probe_id,
            path_id: self.path_id,
            seq: self.seq,
            send_timestamp_us: self.send_timestamp_us,
            padding_len: self.padding_len,
        }
    }

    pub fn encode_append(&self, out: &mut Vec<u8>) -> Result<()> {
        if (self.padding_len as usize) > MHGP_MAX_PADDING_LEN {
            bail!(
                "GameUdpProbePacket padding_len {} exceeds max {MHGP_MAX_PADDING_LEN}",
                self.padding_len
            );
        }
        out.reserve(MHGP_PROBE_HEADER_LEN + self.padding_len as usize);
        out.extend_from_slice(&MHGP_PROBE_MAGIC);
        out.push(MHGP_PROBE_VERSION);
        out.push(u8::from(self.is_response));
        out.extend_from_slice(&self.probe_id.to_be_bytes());
        out.extend_from_slice(&self.path_id.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.send_timestamp_us.to_be_bytes());
        out.extend_from_slice(&self.padding_len.to_be_bytes());
        if self.padding_len > 0 {
            out.resize(out.len() + self.padding_len as usize, 0);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(MHGP_PROBE_HEADER_LEN + self.padding_len as usize);
        self.encode_append(&mut out)?;
        Ok(out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < MHGP_PROBE_HEADER_LEN {
            bail!("MHGP probe too short: {}", buf.len());
        }
        if buf[0..4] != MHGP_PROBE_MAGIC {
            bail!("invalid MHGP magic");
        }
        if buf[4] != MHGP_PROBE_VERSION {
            bail!("unsupported MHGP version {}", buf[4]);
        }
        let is_response = match buf[5] {
            0 => false,
            1 => true,
            other => bail!("invalid MHGP is_response byte {other}"),
        };
        let probe_id = u32::from_be_bytes(buf[6..10].try_into().unwrap());
        let path_id = u16::from_be_bytes([buf[10], buf[11]]);
        let seq = u32::from_be_bytes(buf[12..16].try_into().unwrap());
        let send_timestamp_us = u64::from_be_bytes(buf[16..24].try_into().unwrap());
        let padding_len = u16::from_be_bytes([buf[24], buf[25]]);
        if (padding_len as usize) > MHGP_MAX_PADDING_LEN
            || buf.len() != MHGP_PROBE_HEADER_LEN + padding_len as usize
        {
            bail!(
                "MHGP length mismatch: len={} padding_len={padding_len}",
                buf.len()
            );
        }
        Ok(Self {
            is_response,
            probe_id,
            path_id,
            seq,
            send_timestamp_us,
            padding_len,
        })
    }
}

/// Real UDP echo probe measurement report.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UdpEchoProbeReport {
    pub sent: u32,
    pub received: u32,
    pub rtt_min_ms: f64,
    pub rtt_avg_ms: f64,
    pub rtt_p95_ms: f64,
    pub jitter_ms: f64,
    pub loss_pct: f64,
    pub score: f64,
    /// `true` when `sent >= 10` (short probe windows cannot establish sub-percent loss).
    pub sufficient_samples: bool,
}

/// Run a real native UDP echo probe against `target` (`count` probes, `timeout` per probe)
/// and compute real UDP RTT, RFC 3550 jitter, loss %, and composite gaming score.
pub async fn probe_udp_echo_rtt(
    target: SocketAddr,
    count: u32,
    timeout: Duration,
) -> Result<UdpEchoProbeReport> {
    let bind_addr = match target {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    let _ = set_udp_dscp_ef(&sock);
    probe_udp_echo_rtt_on_socket(&sock, target, 0, count, timeout, 0).await
}

/// Run a native UDP echo probe using an already-bound `UdpSocket`.
pub async fn probe_udp_echo_rtt_on_socket(
    sock: &UdpSocket,
    target: SocketAddr,
    path_id: u16,
    count: u32,
    per_probe_timeout: Duration,
    padding_len: u16,
) -> Result<UdpEchoProbeReport> {
    let sent = count.clamp(1, 64);
    let mut probe_id_bytes = [0u8; 4];
    rand::rng().fill_bytes(&mut probe_id_bytes);
    let probe_id = u32::from_be_bytes(probe_id_bytes);

    let epoch = Instant::now();
    let mut rtts_ms: Vec<f64> = Vec::with_capacity(sent as usize);
    let mut jitter_ms = 0.0f64;
    let mut prev_rtt: Option<f64> = None;
    let mut recv_buf = vec![0u8; 2048];
    let mut tx_buf = Vec::with_capacity(MHGP_PROBE_HEADER_LEN + padding_len as usize);

    for seq in 0..sent {
        let send_us = epoch.elapsed().as_micros() as u64;
        let pkt = GameUdpProbePacket::request(probe_id, path_id, seq, send_us, padding_len);
        tx_buf.clear();
        pkt.encode_append(&mut tx_buf)?;
        sock.send_to(&tx_buf, target).await?;

        let deadline = tokio::time::Instant::now() + per_probe_timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, sock.recv_from(&mut recv_buf)).await {
                Ok(Ok((n, _src))) => {
                    if let Ok(resp) = GameUdpProbePacket::decode(&recv_buf[..n])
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

// ────────────────────────────────────────────────────────────────────────────
// 8. Pure-Rust RFC 8489 + RFC 5780 STUN NAT Behavior Discovery
// ────────────────────────────────────────────────────────────────────────────

/// RFC 5780 Section 4.3 NAT Mapping Behavior (measured independently of filtering).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StunMappingBehavior {
    /// Local socket address equals public mapped address (no NAT translation).
    DirectOpen,
    /// Same public `IP:port` reused across distinct destination IPs and ports (RFC 4787 EIM).
    EndpointIndependent,
    /// Public mapping changes only when destination IP changes.
    AddressDependent,
    /// Public mapping changes whenever destination IP or port changes (Symmetric NAT).
    AddressAndPortDependent,
    /// Could not be determined (e.g. server lacks RFC 5780 `OTHER-ADDRESS` or timed out).
    Unknown,
}

/// RFC 5780 Section 4.4 NAT Filtering Behavior (measured via `CHANGE-REQUEST`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StunFilteringBehavior {
    /// Inbound packets from any IP and any port reach the mapping (Full-Cone filtering).
    EndpointIndependent,
    /// Inbound packets from previously contacted IP (any port) reach the mapping.
    AddressDependent,
    /// Only packets from previously contacted exact `IP:port` reach the mapping.
    AddressAndPortDependent,
    /// Could not be determined (server lacks RFC 5780 support or unreachable).
    Unknown,
}

/// Parsed fields from an RFC 8489 / RFC 5780 STUN Binding Success Response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StunBindingResponse {
    pub transaction_id: [u8; 12],
    pub mapped_addr: Option<SocketAddr>,
    pub other_addr: Option<SocketAddr>,
    pub response_origin: Option<SocketAddr>,
}

/// Independent NAT Mapping + Filtering discovery report (NEVER fakes NAT Type A!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StunNatReport {
    pub mapping: StunMappingBehavior,
    pub filtering: StunFilteringBehavior,
    pub public_endpoint: Option<SocketAddr>,
    pub other_server_addr: Option<SocketAddr>,
    pub rfc5780_supported: bool,
    /// `true` ONLY when RFC 5780 verified BOTH Endpoint-Independent Mapping AND
    /// Endpoint-Independent Filtering!
    pub is_full_cone_verified: bool,
}

/// Build an RFC 8489 STUN Binding Request with optional RFC 5780 `CHANGE-REQUEST` attribute.
pub fn build_stun_binding_request(
    transaction_id: [u8; 12],
    change_ip: bool,
    change_port: bool,
) -> Vec<u8> {
    let has_change_req = change_ip || change_port;
    let body_len: u16 = if has_change_req { 8 } else { 0 };
    let mut out = Vec::with_capacity(20 + body_len as usize);
    out.extend_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    out.extend_from_slice(&body_len.to_be_bytes());
    out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(&transaction_id);
    if has_change_req {
        let mut flags: u32 = 0;
        if change_ip {
            flags |= 0x04;
        }
        if change_port {
            flags |= 0x02;
        }
        out.extend_from_slice(&STUN_ATTR_CHANGE_REQUEST.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
    }
    out
}

fn push_stun_addr_attr(
    out: &mut Vec<u8>,
    attr_type: u16,
    addr: SocketAddr,
    xor: bool,
    txn_id: &[u8; 12],
) {
    let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
    match addr {
        SocketAddr::V4(v4) => {
            out.extend_from_slice(&attr_type.to_be_bytes());
            out.extend_from_slice(&8u16.to_be_bytes());
            out.push(0);
            out.push(0x01); // IPv4
            let port = if xor {
                v4.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16)
            } else {
                v4.port()
            };
            out.extend_from_slice(&port.to_be_bytes());
            let mut oct = v4.ip().octets();
            if xor {
                for i in 0..4 {
                    oct[i] ^= cookie[i];
                }
            }
            out.extend_from_slice(&oct);
        }
        SocketAddr::V6(v6) => {
            out.extend_from_slice(&attr_type.to_be_bytes());
            out.extend_from_slice(&20u16.to_be_bytes());
            out.push(0);
            out.push(0x02); // IPv6
            let port = if xor {
                v6.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16)
            } else {
                v6.port()
            };
            out.extend_from_slice(&port.to_be_bytes());
            let mut oct = v6.ip().octets();
            if xor {
                for i in 0..4 {
                    oct[i] ^= cookie[i];
                }
                for i in 0..12 {
                    oct[4 + i] ^= txn_id[i];
                }
            }
            out.extend_from_slice(&oct);
        }
    }
}

/// Build an RFC 8489 + RFC 5780 STUN Binding Success Response (used by relay diagnostic
/// responders and loopback NAT behavior verification tests).
pub fn build_stun_binding_response(
    transaction_id: [u8; 12],
    mapped_addr: SocketAddr,
    response_origin: Option<SocketAddr>,
    other_addr: Option<SocketAddr>,
) -> Vec<u8> {
    let mut attrs = Vec::with_capacity(64);
    push_stun_addr_attr(
        &mut attrs,
        STUN_ATTR_XOR_MAPPED_ADDRESS,
        mapped_addr,
        true,
        &transaction_id,
    );
    if let Some(origin) = response_origin {
        push_stun_addr_attr(
            &mut attrs,
            STUN_ATTR_RESPONSE_ORIGIN,
            origin,
            false,
            &transaction_id,
        );
    }
    if let Some(other) = other_addr {
        push_stun_addr_attr(
            &mut attrs,
            STUN_ATTR_OTHER_ADDRESS,
            other,
            false,
            &transaction_id,
        );
    }
    let mut out = Vec::with_capacity(20 + attrs.len());
    out.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    out.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(&transaction_id);
    out.extend_from_slice(&attrs);
    out
}

fn decode_stun_addr_attr(val: &[u8], xor: bool, txn_id: &[u8; 12]) -> Result<SocketAddr> {
    if val.len() < 4 {
        bail!("STUN address attribute too short");
    }
    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let port = if xor {
        raw_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16)
    } else {
        raw_port
    };
    let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
    match family {
        0x01 => {
            if val.len() < 8 {
                bail!("STUN IPv4 address attribute too short");
            }
            let mut oct = [val[4], val[5], val[6], val[7]];
            if xor {
                for i in 0..4 {
                    oct[i] ^= cookie[i];
                }
            }
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(oct)), port))
        }
        0x02 => {
            if val.len() < 20 {
                bail!("STUN IPv6 address attribute too short");
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&val[4..20]);
            if xor {
                for i in 0..4 {
                    oct[i] ^= cookie[i];
                }
                for i in 0..12 {
                    oct[4 + i] ^= txn_id[i];
                }
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port))
        }
        other => bail!("unsupported STUN address family 0x{other:02x}"),
    }
}

/// Parse an RFC 8489 / RFC 5780 STUN Binding Success Response, verifying magic cookie and
/// transaction ID, and extracting `XOR-MAPPED-ADDRESS` (IPv4/IPv6), `OTHER-ADDRESS`, and
/// `RESPONSE-ORIGIN`.
pub fn parse_stun_binding_response(
    packet: &[u8],
    expected_txn_id: &[u8; 12],
) -> Result<StunBindingResponse> {
    if packet.len() < 20 {
        bail!("STUN packet too short: {}", packet.len());
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if msg_type != STUN_BINDING_RESPONSE {
        bail!("unexpected STUN message type 0x{msg_type:04x}");
    }
    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if !msg_len.is_multiple_of(4) || 20 + msg_len > packet.len() {
        bail!(
            "invalid STUN message length {msg_len} for packet size {}",
            packet.len()
        );
    }
    let cookie = u32::from_be_bytes(packet[4..8].try_into().unwrap());
    if cookie != STUN_MAGIC_COOKIE {
        bail!("invalid STUN magic cookie 0x{cookie:08x}");
    }
    let mut txn_id = [0u8; 12];
    txn_id.copy_from_slice(&packet[8..20]);
    if &txn_id != expected_txn_id {
        bail!("STUN transaction ID mismatch");
    }

    let mut xor_mapped: Option<SocketAddr> = None;
    let mut plain_mapped: Option<SocketAddr> = None;
    let mut other_addr: Option<SocketAddr> = None;
    let mut response_origin: Option<SocketAddr> = None;

    let mut pos = 20usize;
    let end = 20 + msg_len;
    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let attr_len = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            bail!("truncated STUN attribute 0x{attr_type:04x}");
        }
        let val = &packet[pos..pos + attr_len];
        match attr_type {
            STUN_ATTR_XOR_MAPPED_ADDRESS => {
                xor_mapped = Some(decode_stun_addr_attr(val, true, &txn_id)?);
            }
            STUN_ATTR_MAPPED_ADDRESS => {
                plain_mapped = Some(decode_stun_addr_attr(val, false, &txn_id)?);
            }
            STUN_ATTR_OTHER_ADDRESS | STUN_ATTR_CHANGED_ADDRESS_LEGACY if other_addr.is_none() => {
                other_addr = Some(decode_stun_addr_attr(val, false, &txn_id)?);
            }
            STUN_ATTR_RESPONSE_ORIGIN | STUN_ATTR_SOURCE_ADDRESS_LEGACY
                if response_origin.is_none() =>
            {
                response_origin = Some(decode_stun_addr_attr(val, false, &txn_id)?);
            }
            _ => {}
        }
        // RFC 8489 Section 14: attributes are padded to 4-byte boundaries.
        let padded = (attr_len + 3) & !3;
        pos = (pos + padded).min(end);
    }

    Ok(StunBindingResponse {
        transaction_id: txn_id,
        mapped_addr: xor_mapped.or(plain_mapped),
        other_addr,
        response_origin,
    })
}

async fn stun_roundtrip<F>(
    sock: &UdpSocket,
    target: SocketAddr,
    change_ip: bool,
    change_port: bool,
    timeout: Duration,
    mut accept_src: F,
) -> Option<(StunBindingResponse, SocketAddr)>
where
    F: FnMut(SocketAddr) -> bool,
{
    let mut txn_id = [0u8; 12];
    rand::rng().fill_bytes(&mut txn_id);
    let req = build_stun_binding_request(txn_id, change_ip, change_port);
    if sock.send_to(&req, target).await.is_err() {
        return None;
    }
    let mut buf = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return None;
        }
        match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                if accept_src(src)
                    && let Ok(resp) = parse_stun_binding_response(&buf[..n], &txn_id)
                    && resp.response_origin.is_none_or(|origin| origin == src)
                {
                    return Some((resp, src));
                }
            }
            Ok(Err(_)) | Err(_) => return None,
        }
    }
}

async fn run_stun_filtering_tests(
    filtering_sock: &UdpSocket,
    primary_server: SocketAddr,
    other_addr: SocketAddr,
    timeout: Duration,
    run_initial_binding: bool,
) -> StunFilteringBehavior {
    if run_initial_binding {
        let Some((init_resp, _)) = stun_roundtrip(
            filtering_sock,
            primary_server,
            false,
            false,
            timeout,
            |src| src == primary_server,
        )
        .await
        else {
            return StunFilteringBehavior::Unknown;
        };
        if init_resp.other_addr != Some(other_addr) {
            return StunFilteringBehavior::Unknown;
        }
    }

    // RFC 5780 Section 4.4 Test II: request response from alternate IP AND alternate port,
    // strictly verifying the reply arrived from the EXACT advertised `OTHER-ADDRESS` (`other_addr`)
    // and that `RESPONSE-ORIGIN` (when present) matches `src`!
    let expected_alt_port = SocketAddr::new(primary_server.ip(), other_addr.port());
    if stun_roundtrip(
        filtering_sock,
        primary_server,
        true,
        true,
        timeout,
        |src| src == other_addr,
    )
    .await
    .is_some()
    {
        StunFilteringBehavior::EndpointIndependent
    } else if stun_roundtrip(
        filtering_sock,
        primary_server,
        false,
        true,
        timeout,
        |src| src == expected_alt_port,
    )
    .await
    .is_some()
    {
        // RFC 5780 Section 4.4 Test III: response strictly from `primary.ip():other_addr.port()`.
        StunFilteringBehavior::AddressDependent
    } else {
        StunFilteringBehavior::AddressAndPortDependent
    }
}

async fn run_stun_mapping_tests(
    mapping_sock: &UdpSocket,
    primary_server: SocketAddr,
    other_addr: SocketAddr,
    m1: SocketAddr,
    timeout: Duration,
) -> StunMappingBehavior {
    let local_addr = mapping_sock.local_addr().ok();
    if local_addr.is_some_and(|la| la == m1) {
        return StunMappingBehavior::DirectOpen;
    }
    // Test II: alternate IP, primary port.
    let alt_ip_same_port = SocketAddr::new(other_addr.ip(), primary_server.port());
    match stun_roundtrip(
        mapping_sock,
        alt_ip_same_port,
        false,
        false,
        timeout,
        |src| src == alt_ip_same_port,
    )
    .await
    {
        Some((resp2, _)) if resp2.mapped_addr == Some(m1) => {
            StunMappingBehavior::EndpointIndependent
        }
        Some((resp2, _)) => {
            // Test III: alternate IP, alternate port.
            match stun_roundtrip(
                mapping_sock,
                other_addr,
                false,
                false,
                timeout,
                |src| src == other_addr,
            )
            .await
            {
                Some((resp3, _)) if resp3.mapped_addr == resp2.mapped_addr => {
                    StunMappingBehavior::AddressDependent
                }
                Some((resp3, _)) if resp3.mapped_addr.is_some() => {
                    StunMappingBehavior::AddressAndPortDependent
                }
                _ => StunMappingBehavior::Unknown,
            }
        }
        None => StunMappingBehavior::Unknown,
    }
}

/// Perform full RFC 8489 + RFC 5780 NAT Mapping & Filtering Behavior Discovery against
/// `primary_server` using TWO independent fresh local UDP sockets:
/// - Socket 1 runs RFC 5780 §4.3 Mapping Behavior tests (`Primary`, `AltIP:PrimaryPort`, `AltIP:AltPort`).
/// - Socket 2 (brand-new fresh socket that ONLY contacts `Primary IP:port`!) runs RFC 5780 §4.4
///   Filtering Behavior tests so outbound probes to `AltIP` can NEVER contaminate NAT filtering state!
///
/// Strictly reports `Unknown` when the server is unreachable or lacks RFC 5780
/// `OTHER-ADDRESS` support — NEVER fakes Full-Cone / NAT Type A!
pub async fn probe_stun_nat_behavior(
    primary_server: SocketAddr,
    timeout: Duration,
) -> Result<StunNatReport> {
    let bind_addr = match primary_server {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let mapping_sock = UdpSocket::bind(bind_addr).await?;
    let filtering_sock = UdpSocket::bind(bind_addr).await?;
    probe_stun_nat_behavior_on_sockets(&mapping_sock, &filtering_sock, primary_server, timeout).await
}

/// Perform RFC 8489 + RFC 5780 NAT Mapping & Filtering Discovery using two distinct caller-owned
/// UDP sockets (`mapping_sock` for §4.3, untouched `filtering_sock` for §4.4).
pub async fn probe_stun_nat_behavior_on_sockets(
    mapping_sock: &UdpSocket,
    filtering_sock: &UdpSocket,
    primary_server: SocketAddr,
    timeout: Duration,
) -> Result<StunNatReport> {
    // Test I on Socket 1: Basic Binding Request to primary IP:port.
    let Some((resp1, _)) = stun_roundtrip(
        mapping_sock,
        primary_server,
        false,
        false,
        timeout,
        |src| src == primary_server,
    )
    .await
    else {
        return Ok(StunNatReport {
            mapping: StunMappingBehavior::Unknown,
            filtering: StunFilteringBehavior::Unknown,
            public_endpoint: None,
            other_server_addr: None,
            rfc5780_supported: false,
            is_full_cone_verified: false,
        });
    };

    let mapped1 = resp1.mapped_addr;
    let Some(other_addr) = resp1
        .other_addr
        .filter(|oa| oa.ip() != primary_server.ip() && oa.port() != primary_server.port())
    else {
        // RFC 5780 requires OTHER-ADDRESS with distinct IP and port; never infer Full-Cone!
        return Ok(StunNatReport {
            mapping: StunMappingBehavior::Unknown,
            filtering: StunFilteringBehavior::Unknown,
            public_endpoint: mapped1,
            other_server_addr: resp1.other_addr,
            rfc5780_supported: false,
            is_full_cone_verified: false,
        });
    };

    let Some(m1) = mapped1 else {
        return Ok(StunNatReport {
            mapping: StunMappingBehavior::Unknown,
            filtering: StunFilteringBehavior::Unknown,
            public_endpoint: None,
            other_server_addr: Some(other_addr),
            rfc5780_supported: false,
            is_full_cone_verified: false,
        });
    };

    // §4.3 Mapping Behavior on Socket 1.
    let mapping = run_stun_mapping_tests(mapping_sock, primary_server, other_addr, m1, timeout).await;

    // §4.4 Filtering Behavior on brand-new Socket 2 (which has NEVER contacted `other_addr.ip()`!).
    let filtering =
        run_stun_filtering_tests(filtering_sock, primary_server, other_addr, timeout, true).await;

    let is_full_cone_verified = matches!(
        mapping,
        StunMappingBehavior::DirectOpen | StunMappingBehavior::EndpointIndependent
    ) && filtering == StunFilteringBehavior::EndpointIndependent;

    Ok(StunNatReport {
        mapping,
        filtering,
        public_endpoint: Some(m1),
        other_server_addr: Some(other_addr),
        rfc5780_supported: true,
        is_full_cone_verified,
    })
}

/// Perform RFC 8489 + RFC 5780 NAT Mapping & Filtering Behavior Discovery using an
/// existing single UDP socket (so an accelerated Exit mapping can be tested directly).
///
/// Runs §4.4 Filtering BEFORE §4.3 Mapping so outbound mapping probes to `AltIP` never
/// open an address-dependent pinhole before `CHANGE-REQUEST(IP+Port)` is evaluated!
pub async fn probe_stun_nat_behavior_on_socket(
    sock: &UdpSocket,
    primary_server: SocketAddr,
    timeout: Duration,
) -> Result<StunNatReport> {
    // Test I: Basic Binding Request to primary IP:port.
    let Some((resp1, _)) = stun_roundtrip(
        sock,
        primary_server,
        false,
        false,
        timeout,
        |src| src == primary_server,
    )
    .await
    else {
        return Ok(StunNatReport {
            mapping: StunMappingBehavior::Unknown,
            filtering: StunFilteringBehavior::Unknown,
            public_endpoint: None,
            other_server_addr: None,
            rfc5780_supported: false,
            is_full_cone_verified: false,
        });
    };

    let mapped1 = resp1.mapped_addr;
    let Some(other_addr) = resp1
        .other_addr
        .filter(|oa| oa.ip() != primary_server.ip() && oa.port() != primary_server.port())
    else {
        return Ok(StunNatReport {
            mapping: StunMappingBehavior::Unknown,
            filtering: StunFilteringBehavior::Unknown,
            public_endpoint: mapped1,
            other_server_addr: resp1.other_addr,
            rfc5780_supported: false,
            is_full_cone_verified: false,
        });
    };

    let Some(m1) = mapped1 else {
        return Ok(StunNatReport {
            mapping: StunMappingBehavior::Unknown,
            filtering: StunFilteringBehavior::Unknown,
            public_endpoint: None,
            other_server_addr: Some(other_addr),
            rfc5780_supported: false,
            is_full_cone_verified: false,
        });
    };

    // §4.4 Filtering FIRST (before any outbound packet is sent to `other_addr.ip()`!).
    let filtering =
        run_stun_filtering_tests(sock, primary_server, other_addr, timeout, false).await;

    // §4.3 Mapping SECOND.
    let mapping = run_stun_mapping_tests(sock, primary_server, other_addr, m1, timeout).await;

    let is_full_cone_verified = matches!(
        mapping,
        StunMappingBehavior::DirectOpen | StunMappingBehavior::EndpointIndependent
    ) && filtering == StunFilteringBehavior::EndpointIndependent;

    Ok(StunNatReport {
        mapping,
        filtering,
        public_endpoint: Some(m1),
        other_server_addr: Some(other_addr),
        rfc5780_supported: true,
        is_full_cone_verified,
    })
}

// ────────────────────────────────────────────────────────────────────────────
// 9. Cross-Platform Best-Effort DSCP EF Socket Marking (Preserving ECN Bits!)
// ────────────────────────────────────────────────────────────────────────────

/// Best-effort set DSCP EF (`46 << 2 = 0xB8`) on a `tokio::net::UdpSocket`, preserving
/// the lower 2 ECN bits (`0x03`) so ECN signaling is never clobbered. Never fails the
/// socket if unprivileged or unsupported by the host kernel.
#[cfg(unix)]
pub fn set_udp_dscp_ef(sock: &UdpSocket) -> bool {
    use std::os::unix::io::AsRawFd;

    let is_v6 = sock.local_addr().is_ok_and(|a| a.is_ipv6());
    let fd = sock.as_raw_fd();
    unsafe {
        let (level, optname) = if is_v6 {
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
        } else {
            (libc::IPPROTO_IP, libc::IP_TOS)
        };
        let mut cur: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let ecn = if libc::getsockopt(
            fd,
            level,
            optname,
            (&mut cur as *mut libc::c_int).cast(),
            &mut len,
        ) == 0
        {
            cur & 0x03
        } else {
            0
        };
        let desired: libc::c_int = ecn | (DSCP_EF_TOS as libc::c_int);
        libc::setsockopt(
            fd,
            level,
            optname,
            (&desired as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) == 0
    }
}

/// Best-effort set DSCP EF (`46 << 2 = 0xB8`) on Windows via Winsock2 `setsockopt`
/// (`IP_TOS` for IPv4, `IPV6_TCLASS` for IPv6), preserving the lower 2 ECN bits (`0x03`).
/// Never fails the socket if unsupported or restricted by host QoS policy.
#[cfg(windows)]
pub fn set_udp_dscp_ef(sock: &UdpSocket) -> bool {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IP_TOS, IPPROTO_IP, IPPROTO_IPV6, IPV6_TCLASS, SOCKET, getsockopt, setsockopt,
    };

    let is_v6 = sock.local_addr().is_ok_and(|a| a.is_ipv6());
    let raw = sock.as_raw_socket() as SOCKET;
    let (level, optname) = if is_v6 {
        (IPPROTO_IPV6, IPV6_TCLASS)
    } else {
        (IPPROTO_IP, IP_TOS)
    };
    unsafe {
        let mut cur: i32 = 0;
        let mut len: i32 = std::mem::size_of::<i32>() as i32;
        if getsockopt(
            raw,
            level,
            optname,
            (&mut cur as *mut i32).cast::<u8>(),
            &mut len,
        ) != 0
        {
            return false;
        }
        let ecn = cur & 0x03;
        let desired: i32 = ecn | (DSCP_EF_TOS as i32);
        setsockopt(
            raw,
            level,
            optname,
            (&desired as *const i32).cast::<u8>(),
            std::mem::size_of::<i32>() as i32,
        ) == 0
    }
}

#[cfg(not(any(unix, windows)))]
pub fn set_udp_dscp_ef(_sock: &UdpSocket) -> bool {
    false
}

// ────────────────────────────────────────────────────────────────────────────
// Unit & Integration Tests (Covering Codex Section 10 Gates!)
// ────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::game_fec::{GameFecDecoder, GameFecEncoder};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU16, Ordering};

    #[test]
    fn wire_control_and_27byte_udp_data_plane_roundtrip() {
        let open = GameControlMsg::OpenGame(OpenGameV1 {
            version: MHGS_VERSION,
            credential_revision: 7,
            user_token: [0x42u8; 32],
            device_id: "pc-win-01".to_string(),
            requested_exit: "exit-jp-01".to_string(),
            mapping_id: 0xDEAD_BEEF_1234_5678,
            addr_family_v6: false,
            initial_destination: Some("203.0.113.10:27015".parse().unwrap()),
            requested_features: GAME_FEAT_XOR_FEC | GAME_FEAT_DUAL_PATH,
            requested_max_payload: 1312,
        });
        let encoded = open.encode().unwrap();
        assert_eq!(&encoded[0..4], &MHGS_CONTROL_MAGIC);
        assert_eq!(GameControlMsg::decode(&encoded).unwrap(), open);

        let accept = GameControlMsg::GameAccept(GameAcceptV1 {
            status: GAME_STATUS_OK,
            session_id: 0x1122_3344_5566_7788,
            relay_udp_port: 19443,
            destination_id: 1,
            max_payload: 1312,
            idle_timeout_secs: 300,
            accepted_features: GAME_FEAT_XOR_FEC,
            public_bind_port: 42100,
            message: String::new(),
        });
        assert_eq!(
            GameControlMsg::decode(&accept.encode().unwrap()).unwrap(),
            accept
        );

        let reg = GameControlMsg::RegisterDest(RegisterDestV1 {
            session_id: 0x1122_3344_5566_7788,
            dst_id: 2,
            destination: "[2001:db8::9]:3074".parse().unwrap(),
        });
        assert_eq!(GameControlMsg::decode(&reg.encode().unwrap()).unwrap(), reg);

        let set_fec = GameControlMsg::SetDownlinkFec {
            session_id: 0x1122_3344_5566_7788,
            policy: GameFecPolicy::XorParity(4),
        };
        assert_eq!(
            GameControlMsg::decode(&set_fec.encode().unwrap()).unwrap(),
            set_fec
        );

        // Steady-state UDP frame MUST add exact 27-byte total overhead (10B outer + 17B MHG1).
        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let payload = b"valorant-tick-128hz";
        let mhg1 = enc.encode_packet(payload).unwrap().pop().unwrap();
        let frame = encode_game_udp_frame(0x1122_3344_5566_7788, 1, &mhg1).unwrap();
        assert_eq!(frame.len(), payload.len() + GAME_UDP_FIXED_OVERHEAD);
        assert_eq!(GAME_UDP_FIXED_OVERHEAD, 27);
        let dec = decode_game_udp_frame(&frame).unwrap();
        assert_eq!(dec.session_id, 0x1122_3344_5566_7788);
        assert_eq!(
            dec.body,
            GameUdpFrameBody::Registered {
                dst_id: 1,
                mhg1: &mhg1
            }
        );

        // Inline IPv4/IPv6 + Probe + Keepalive (`dst_id == 0`) roundtrips.
        let v6_addr: SocketAddr = "[2001:db8::42]:50000".parse().unwrap();
        let inline_v6 = encode_game_udp_inline(99, v6_addr, &mhg1).unwrap();
        let dec_v6 = decode_game_udp_frame(&inline_v6).unwrap();
        assert_eq!(
            dec_v6.body,
            GameUdpFrameBody::InlineAddr {
                addr: v6_addr,
                mhg1: &mhg1
            }
        );

        let probe = GameUdpProbePacket::request(77, 1, 5, 123_456, 32);
        let mut pbuf = Vec::new();
        encode_game_udp_probe_into(99, false, &probe, &mut pbuf).unwrap();
        assert_eq!(
            decode_game_udp_frame(&pbuf).unwrap().body,
            GameUdpFrameBody::ProbeReq(probe)
        );

        let mut kbuf = Vec::new();
        encode_game_udp_keepalive_into(99, 12, 999_000, &mut kbuf).unwrap();
        assert_eq!(
            decode_game_udp_frame(&kbuf).unwrap().body,
            GameUdpFrameBody::Keepalive {
                seq: 12,
                timestamp_us: 999_000
            }
        );
    }

    #[test]
    fn mtu_budget_and_anti_double_duplication_guard_enforce_codex_rules() {
        // Codex Section 6.3 exact check: IPv6-over-IPv6 at TUN MTU 1360 -> 1312 B max game payload.
        assert_eq!(
            compute_game_max_payload(DEFAULT_GAME_TUN_MTU, true, true, 0).unwrap(),
            1312
        );
        // IPv4-over-IPv4 at TUN MTU 1360 -> min(1360 - 28, 1500 - 117) = 1332 B.
        assert_eq!(
            compute_game_max_payload(DEFAULT_GAME_TUN_MTU, false, false, 0).unwrap(),
            1332
        );
        assert!(compute_game_max_payload(400, false, false, 0).is_err());

        // Anti-double-duplication guard:
        // 1. Overlay Aggregate MUST be rejected for live game sessions.
        assert!(
            resolve_effective_multipath_pairing(
                OverlayMultipathPolicy::Aggregate,
                GameFecPolicy::Off
            )
            .is_err()
        );
        // 2. Overlay Redundant => Game MUST be coerced to Off.
        let r = resolve_effective_multipath_pairing(
            OverlayMultipathPolicy::Redundant,
            GameFecPolicy::DualPathRace,
        )
        .unwrap();
        assert_eq!(r.overlay_mode, OverlayMultipathPolicy::Redundant);
        assert_eq!(r.game_fec_policy, GameFecPolicy::Off);
        assert!(r.adjusted);

        // 3. Game DualPathRace => Overlay MUST use ActiveStandby pinned legs.
        let d = resolve_effective_multipath_pairing(
            OverlayMultipathPolicy::SinglePath,
            GameFecPolicy::DualPathRace,
        )
        .unwrap();
        assert_eq!(d.overlay_mode, OverlayMultipathPolicy::ActiveStandby);
        assert_eq!(d.game_fec_policy, GameFecPolicy::DualPathRace);
        assert!(d.adjusted);
    }

    #[test]
    fn bulk_cdn_isolation_produces_zero_game_fec_bytes_and_budget_guard_protects_mappings() {
        let bulk_hosts = [
            "cache1-hkg1.steamcontent.com",
            "cdn.cloudflare.steamstatic.com",
            "dl.steam.clngaa.com",
            "fastly-download.epicgames.com",
            "download.epicgames.com",
            "blzddist1-a.akamaihd.net",
            "valorant.secure.dyn.riotcdn.net",
        ];

        let mut game_fec_bytes_for_cdn = 0usize;
        for host in bulk_hosts {
            let cls = classify_game_traffic(&TrafficClassifyInput {
                is_daemon_or_overlay: false,
                is_udp: true,
                dst_host: Some(host),
                dst_ip: None,
                dst_port: 443,
                process_name: Some("steam.exe"),
                matched_game_server_cidr: false,
                matched_voice_port_or_host: false,
                matched_game_profile: true, // Broad process match MUST NOT override BulkCdn!
            });
            assert_eq!(cls, GameTrafficClass::BulkCdn, "host {host} must be BulkCdn");
            if cls.allows_game_fec() {
                game_fec_bytes_for_cdn += 1200;
            }
        }
        assert_eq!(
            game_fec_bytes_for_cdn, 0,
            "Steam/Epic/Riot/Blizzard CDN hosts must incur ZERO game FEC bytes"
        );

        // Verified match UDP gets MatchUdp -> allows FEC.
        let match_cls = classify_game_traffic(&TrafficClassifyInput {
            is_daemon_or_overlay: false,
            is_udp: true,
            dst_host: None,
            dst_ip: Some("203.0.113.55".parse().unwrap()),
            dst_port: 27015,
            process_name: Some("cs2.exe"),
            matched_game_server_cidr: true,
            matched_voice_port_or_host: false,
            matched_game_profile: true,
        });
        assert_eq!(match_cls, GameTrafficClass::MatchUdp);
        assert!(match_cls.allows_game_fec());

        // Per-mapping RedundancyBudgetGuard suppresses FEC on sustained bulk throughput.
        let mut guard = RedundancyBudgetGuard::new(64 * 1024);
        assert!(guard.observe_and_allow_redundancy(0, 1000));
        // Push 200 KiB inside 1 s -> fast-trips suppression without dropping mapping.
        for i in 0..160u64 {
            let _ = guard.observe_and_allow_redundancy(i * 5, 1300);
        }
        assert!(guard.is_redundancy_suppressed());
    }

    #[test]
    fn adaptive_fec_hysteresis_rate_k_clamping_and_congestion_backoff() {
        // Rate-aware k clamping inside 10 ms deadline.
        assert_eq!(effective_xor_k(60.0, 10, 6), 2);
        assert_eq!(effective_xor_k(250.0, 10, 6), 3);
        assert_eq!(effective_xor_k(600.0, 10, 6), 6);

        let mut ctrl = AdaptiveFecController::new();
        assert_eq!(ctrl.current_decision().policy, GameFecPolicy::Off);

        // 2 degraded windows -> NOT yet escalated (requires 3 consecutive windows).
        let mild_loss = AdaptiveWindowSample {
            loss_pct: 0.6,
            burst_loss_detected: false,
            pps: 600.0,
            rtt_inflation_ms: 2.0,
            has_independent_second_path: true,
        };
        assert_eq!(ctrl.observe_window(mild_loss).policy, GameFecPolicy::Off);
        assert_eq!(ctrl.observe_window(mild_loss).policy, GameFecPolicy::Off);
        // 3rd degraded window -> escalates to XorParity(6).
        assert_eq!(
            ctrl.observe_window(mild_loss).policy,
            GameFecPolicy::XorParity(6)
        );

        // 3 consecutive severe-loss windows with second path -> escalates to DualPathRace.
        // During the first 2 windows (still in tier 1), rate-aware clamping adapts k from 6 -> 2 at 128 pps!
        let severe = AdaptiveWindowSample {
            loss_pct: 4.0,
            burst_loss_detected: true,
            pps: 128.0,
            rtt_inflation_ms: 4.0,
            has_independent_second_path: true,
        };
        for _ in 0..2 {
            assert_eq!(
                ctrl.observe_window(severe).policy,
                GameFecPolicy::XorParity(2)
            );
        }
        assert_eq!(
            ctrl.observe_window(severe).policy,
            GameFecPolicy::DualPathRace
        );

        // Persistent RTT inflation (>= 25 ms for 2 windows) steps down redundancy & flags switch!
        let congested = AdaptiveWindowSample {
            loss_pct: 4.0,
            burst_loss_detected: false,
            pps: 128.0,
            rtt_inflation_ms: 35.0,
            has_independent_second_path: true,
        };
        let d1 = ctrl.observe_window(congested);
        assert!(d1.congested);
        let d2 = ctrl.observe_window(congested);
        assert!(d2.congested);
        assert!(d2.request_route_switch);
        assert_ne!(d2.policy, GameFecPolicy::DualPathRace);

        // Slow de-escalation requires 15 consecutive healthy windows.
        let healthy = AdaptiveWindowSample {
            loss_pct: 0.0,
            burst_loss_detected: false,
            pps: 128.0,
            rtt_inflation_ms: 1.0,
            has_independent_second_path: true,
        };
        for _ in 0..14 {
            assert_ne!(ctrl.observe_window(healthy).policy, GameFecPolicy::Off);
        }
        assert_eq!(ctrl.observe_window(healthy).policy, GameFecPolicy::Off);
    }

    #[test]
    fn route_scorer_entry_hysteresis_and_strict_live_match_exit_pinning() {
        // Codex Section 5.2 exact table verification.
        assert!((compute_game_route_score(35.0, 10.0, 2.0) - 68.0).abs() < 1e-6);
        assert!((compute_game_route_score(43.0, 2.0, 0.2) - 48.8).abs() < 1e-6);
        assert!((compute_game_route_score(50.0, 1.0, 0.0) - 52.5).abs() < 1e-6);

        let mut selector = GameRouteSelector::new();
        let entry_pref = GameAccelEntrySelection::default();
        let exit_pref = GameAccelExitSelection {
            mode: GameExitMode::Auto,
            exit_region: "jp".to_string(),
            exit_node_id: None,
            pin_during_match: true,
        };

        let entries_t0 = vec![
            GameRouteCandidate {
                node_id: "po0-gz".into(),
                region: "cn-south".into(),
                rtt_ms: 14.0,
                jitter_ms: 1.0,
                loss_pct: 0.0,
                healthy: true,
                carrier_group: Some("ct".into()),
            },
            GameRouteCandidate {
                node_id: "tencent-sh".into(),
                region: "cn-east".into(),
                rtt_ms: 22.0,
                jitter_ms: 1.5,
                loss_pct: 0.0,
                healthy: true,
                carrier_group: Some("bgp".into()),
            },
        ];
        let exits_t0 = vec![
            GameRouteCandidate {
                node_id: "exit-jp-01".into(),
                region: "jp".into(),
                rtt_ms: 40.0,
                jitter_ms: 2.0,
                loss_pct: 0.0,
                healthy: true,
                carrier_group: None,
            },
            GameRouteCandidate {
                node_id: "exit-jp-02".into(),
                region: "jp".into(),
                rtt_ms: 55.0,
                jitter_ms: 2.0,
                loss_pct: 0.0,
                healthy: true,
                carrier_group: None,
            },
        ];

        let sel0 = selector
            .select(&entry_pref, &exit_pref, &entries_t0, &exits_t0, false)
            .unwrap();
        assert_eq!(sel0.primary_entry_id, "po0-gz");
        assert_eq!(sel0.backup_entry_id.as_deref(), Some("tencent-sh"));
        assert_eq!(sel0.exit_node_id, "exit-jp-01");

        // Mid-match: exit-jp-02 suddenly becomes 30 ms faster AND po0-gz dies!
        // -> Entry MUST fail over immediately to tencent-sh, while Exit MUST stay pinned to exit-jp-01!
        let mut entries_t1 = entries_t0.clone();
        entries_t1[0].healthy = false;
        let mut exits_t1 = exits_t0.clone();
        exits_t1[1].rtt_ms = 12.0;

        let sel1 = selector
            .select(&entry_pref, &exit_pref, &entries_t1, &exits_t1, true)
            .unwrap();
        assert_eq!(sel1.primary_entry_id, "tencent-sh");
        assert_eq!(sel1.exit_node_id, "exit-jp-01");
        assert!(sel1.match_pinned);
    }

    #[test]
    fn dual_path_2pct_plus_2pct_5000_packets_achieves_near_zero_loss_and_first_packet_wins() {
        // Codex Gate #4: Independent dual-path 2% + 2% loss over 5,000 packets:
        // residual loss <= 0.2% (theoretical 0.04%), 0 duplicate deliveries, lower-RTT wins!
        let total = 5_000u32;
        let mut enc = GameFecEncoder::new(GameFecMode::DualDuplicate).unwrap();
        let mut dec = GameFecDecoder::new();

        // Deterministic PRNG (xorshift64) with independent streams for Path A (18 ms) and Path B (29 ms).
        let mut rng_a: u64 = 0x1234_5678_9ABC_DEF0;
        let mut rng_b: u64 = 0xFEDC_BA98_7654_3210;
        let next_u64 = |state: &mut u64| -> u64 {
            let mut x = *state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *state = x;
            x
        };

        let mut delivered_seqs = std::collections::HashSet::with_capacity(total as usize);
        let mut delivered_total = 0u32;
        let mut delivered_via_faster_a = 0u32;
        let mut delivered_via_slower_b = 0u32;

        for seq in 0..total {
            let payload = seq.to_be_bytes();
            let copies = enc.encode_packet(&payload).unwrap();
            assert_eq!(copies.len(), 2);

            let drop_a = (next_u64(&mut rng_a) % 10_000) < 200; // 2.0%
            let drop_b = (next_u64(&mut rng_b) % 10_000) < 200; // 2.0%

            // Path A (18 ms RTT) arrives first when not dropped; Path B (29 ms RTT) arrives second.
            if !drop_a {
                for pkt in dec.decode_packet(&copies[0]).unwrap() {
                    assert!(
                        delivered_seqs.insert(pkt.seq),
                        "duplicate delivery detected for seq {}",
                        pkt.seq
                    );
                    delivered_total += 1;
                    delivered_via_faster_a += 1;
                }
            }
            if !drop_b {
                for pkt in dec.decode_packet(&copies[1]).unwrap() {
                    assert!(
                        delivered_seqs.insert(pkt.seq),
                        "duplicate delivery detected for seq {}",
                        pkt.seq
                    );
                    delivered_total += 1;
                    delivered_via_slower_b += 1;
                }
            }
        }

        let residual_loss_pct = ((total - delivered_total) as f64) * 100.0 / (total as f64);
        eprintln!(
            "[BENCH gate4] Dual-path 2%+2% ({total} pkts): delivered={delivered_total}, residual_loss={residual_loss_pct:.4}%, pathA_wins={delivered_via_faster_a}, pathB_rescues={delivered_via_slower_b}, dups=0"
        );
        assert!(
            residual_loss_pct <= 0.2,
            "dual-path 2%+2% residual loss {residual_loss_pct:.4}% exceeded 0.2%"
        );
        assert_eq!(delivered_seqs.len() as u32, delivered_total);
        // Faster Path A wins ~98% of deliveries; Path B rescues the ~2% Path A drops!
        assert!(delivered_via_faster_a > 4800);
        assert!(delivered_via_slower_b > 50);
    }

    #[test]
    fn staggered_4ms_burst_loss_recovers_3_consecutive_dropped_packets_100pct() {
        // Codex Gate #5: Staggered 4 ms burst-loss test (3 consecutive packets dropped at 1 ms spacing):
        // primary burst outage hits t = 10..=12 ms (3 consecutive packets lost), while 4 ms staggered
        // secondary copies arrive at t = 14..=16 ms after the burst clears -> 100% recovery!
        let mut enc = GameFecEncoder::new(GameFecMode::DualDuplicate).unwrap();
        let mut dec = GameFecDecoder::new();
        let mut stagger_q = StaggeredSendQueue::new(64, 20);
        let dummy_dst: SocketAddr = "127.0.0.1:9999".parse().unwrap();

        let mut delivered = std::collections::BTreeSet::new();
        let burst_start = 10u64;
        let burst_end = 12u64; // 3 consecutive packets (t=10, 11, 12) completely wiped out!

        for t_ms in 0..30u64 {
            // Send 1 original packet per ms during t = 0..20.
            if t_ms < 20 {
                let copies = enc.encode_packet(&t_ms.to_be_bytes()).unwrap();
                assert_eq!(copies.len(), 2);
                // Primary copy sent immediately at t_ms.
                if !(burst_start..=burst_end).contains(&t_ms) {
                    for pkt in dec.decode_packet(&copies[0]).unwrap() {
                        assert!(delivered.insert(pkt.seq));
                    }
                }
                // Secondary copy staggered by 4 ms via StaggeredSendQueue.
                assert!(stagger_q.enqueue(t_ms, 4, dummy_dst, copies[1].clone()));
            }
            // Drain staggered copies due at t_ms.
            let (_emitted, expired) = stagger_q.drain_due(t_ms, |_dst, wire| {
                if !(burst_start..=burst_end).contains(&t_ms) {
                    for pkt in dec.decode_packet(&wire).unwrap() {
                        assert!(delivered.insert(pkt.seq));
                    }
                }
            });
            assert_eq!(expired, 0);
        }

        assert_eq!(
            delivered.len(),
            20,
            "all 20 packets including 3 consecutive burst-dropped packets must recover 100%"
        );
        // Also verify expired copies are dropped cleanly without transmitting.
        assert!(stagger_q.enqueue(100, 4, dummy_dst, vec![1, 2, 3]));
        let (emitted_late, expired_late) = stagger_q.drain_due(200, |_, _| {});
        assert_eq!(emitted_late, 0);
        assert_eq!(expired_late, 1);
    }

    #[tokio::test]
    async fn loopback_rfc8489_5780_mock_stun_classifies_eim_eif_vs_symmetric_and_missing_5780() {
        // Spawn a real 4-socket loopback RFC 5780 STUN server simulator:
        // - s1 (primary IP:port)
        // - s2 (primary IP, alt port) -> simulates filtering Test III (AddressDependent)
        // - s3 (alt IP/port simulating other_addr) -> simulates mapping Test II/III + filtering Test II
        // Note: on loopback 127.0.0.1 vs 127.0.0.2 (Linux allows binding 127.0.0.2 cleanly!).
        let s_primary = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let p1 = s_primary.local_addr().unwrap();
        let s_alt_port = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let p2 = s_alt_port.local_addr().unwrap();

        // Bind alternate loopback IP (127.0.0.2) on same port p1 (mapping Test II) and alt port p2 (Test III / OTHER-ADDRESS).
        let s_alt_ip_same_port = Arc::new(
            UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), p1.port()))
                .await
                .unwrap(),
        );
        let s_alt_ip_alt_port = Arc::new(
            UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), p2.port()))
                .await
                .unwrap(),
        );
        let other_addr = s_alt_ip_alt_port.local_addr().unwrap();

        // Mode 0 = EIM + EIF (Full Cone), Mode 1 = Symmetric APDM + APDF, Mode 2 = RFC 5389 only (no OTHER-ADDRESS)
        let mode = Arc::new(AtomicU16::new(0));
        let mapped_base = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 42100);

        let sp = Arc::clone(&s_primary);
        let sa_port = Arc::clone(&s_alt_port);
        let sa_both = Arc::clone(&s_alt_ip_alt_port);
        let mode_p = Arc::clone(&mode);
        let t1 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, src)) = sp.recv_from(&mut buf).await {
                if n < 20 {
                    continue;
                }
                let mut txn = [0u8; 12];
                txn.copy_from_slice(&buf[8..20]);
                // Check CHANGE-REQUEST attribute if present.
                let mut change_ip = false;
                let mut change_port = false;
                if n >= 28 {
                    let atype = u16::from_be_bytes([buf[20], buf[21]]);
                    if atype == STUN_ATTR_CHANGE_REQUEST {
                        let flags = u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]);
                        change_ip = (flags & 0x04) != 0;
                        change_port = (flags & 0x02) != 0;
                    }
                }
                let m = mode_p.load(Ordering::Relaxed);
                if change_ip || change_port {
                    if m == 0 {
                        // Full-Cone EIF: reply from alternate IP/port with matching RESPONSE-ORIGIN!
                        let origin = if change_ip { other_addr } else { p2 };
                        let resp =
                            build_stun_binding_response(txn, mapped_base, Some(origin), Some(other_addr));
                        if change_ip {
                            let _ = sa_both.send_to(&resp, src).await;
                        } else {
                            let _ = sa_port.send_to(&resp, src).await;
                        }
                    }
                    // Mode 1 (APDF) drops CHANGE-REQUEST replies to simulate strict firewall filtering!
                    continue;
                }
                let other_opt = if m == 2 { None } else { Some(other_addr) };
                let resp = build_stun_binding_response(txn, mapped_base, Some(p1), other_opt);
                let _ = sp.send_to(&resp, src).await;
            }
        });

        let s_alt_same = Arc::clone(&s_alt_ip_same_port);
        let mode_s2 = Arc::clone(&mode);
        let t2 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, src)) = s_alt_same.recv_from(&mut buf).await {
                if n < 20 {
                    continue;
                }
                let mut txn = [0u8; 12];
                txn.copy_from_slice(&buf[8..20]);
                let mapped = if mode_s2.load(Ordering::Relaxed) == 0 {
                    mapped_base // EIM: identical mapping!
                } else {
                    SocketAddr::new(mapped_base.ip(), mapped_base.port() + 1) // Symmetric!
                };
                let resp = build_stun_binding_response(txn, mapped, None, Some(other_addr));
                let _ = s_alt_same.send_to(&resp, src).await;
            }
        });

        let s_alt_both = Arc::clone(&s_alt_ip_alt_port);
        let mode_s3 = Arc::clone(&mode);
        let t3 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, src)) = s_alt_both.recv_from(&mut buf).await {
                if n < 20 {
                    continue;
                }
                let mut txn = [0u8; 12];
                txn.copy_from_slice(&buf[8..20]);
                let mapped = if mode_s3.load(Ordering::Relaxed) == 0 {
                    mapped_base
                } else {
                    SocketAddr::new(mapped_base.ip(), mapped_base.port() + 2) // APDM!
                };
                let resp = build_stun_binding_response(txn, mapped, None, Some(other_addr));
                let _ = s_alt_both.send_to(&resp, src).await;
            }
        });

        // Case 1: Full-Cone (EndpointIndependent Mapping + EndpointIndependent Filtering)
        mode.store(0, Ordering::Relaxed);
        let r_fc = probe_stun_nat_behavior(p1, Duration::from_millis(200))
            .await
            .unwrap();
        assert!(r_fc.rfc5780_supported);
        assert_eq!(r_fc.mapping, StunMappingBehavior::EndpointIndependent);
        assert_eq!(r_fc.filtering, StunFilteringBehavior::EndpointIndependent);
        assert!(r_fc.is_full_cone_verified);
        assert_eq!(r_fc.public_endpoint, Some(mapped_base));

        // Case 2: Symmetric NAT (AddressAndPortDependent Mapping + AddressAndPortDependent Filtering)
        mode.store(1, Ordering::Relaxed);
        let r_sym = probe_stun_nat_behavior(p1, Duration::from_millis(80))
            .await
            .unwrap();
        assert!(r_sym.rfc5780_supported);
        assert_eq!(r_sym.mapping, StunMappingBehavior::AddressAndPortDependent);
        assert_eq!(
            r_sym.filtering,
            StunFilteringBehavior::AddressAndPortDependent
        );
        assert!(!r_sym.is_full_cone_verified);

        // Case 3: Non-RFC-5780 server (no OTHER-ADDRESS) -> MUST report Unknown, NEVER fake NAT Type A!
        mode.store(2, Ordering::Relaxed);
        let r_no5780 = probe_stun_nat_behavior(p1, Duration::from_millis(100))
            .await
            .unwrap();
        assert!(!r_no5780.rfc5780_supported);
        assert_eq!(r_no5780.mapping, StunMappingBehavior::Unknown);
        assert_eq!(r_no5780.filtering, StunFilteringBehavior::Unknown);
        assert!(!r_no5780.is_full_cone_verified);
        assert_eq!(r_no5780.public_endpoint, Some(mapped_base));

        t1.abort();
        t2.abort();
        t3.abort();
    }

    #[tokio::test]
    async fn native_udp_echo_probe_measures_real_loopback_rtt_and_loss() {
        let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = echo_sock.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = echo_sock.recv_from(&mut buf).await {
                if let Ok(req) = GameUdpProbePacket::decode(&buf[..n])
                    && !req.is_response
                {
                    let resp = req.to_response().encode().unwrap();
                    let _ = echo_sock.send_to(&resp, src).await;
                }
            }
        });

        let report = probe_udp_echo_rtt(target, 12, Duration::from_millis(200))
            .await
            .unwrap();
        assert_eq!(report.sent, 12);
        assert_eq!(report.received, 12);
        assert_eq!(report.loss_pct, 0.0);
        assert!(report.sufficient_samples);
        assert!(report.rtt_avg_ms >= 0.0 && report.rtt_avg_ms < 50.0);
        responder.abort();
    }

    #[test]
    fn codex_p1_14_exit_selection_default_matches_serde_and_pins_during_match() {
        let rust_def = GameAccelExitSelection::default();
        let serde_def: GameAccelExitSelection = serde_json::from_str("{}").unwrap();
        assert!(
            rust_def.pin_during_match,
            "GameAccelExitSelection::default().pin_during_match MUST be true"
        );
        assert_eq!(rust_def, serde_def);

        // Verify live-match pinning actually holds with GameAccelExitSelection::default() over 5 windows!
        let mut selector = GameRouteSelector::new();
        let entry_pref = GameAccelEntrySelection::default();
        let entries = vec![GameRouteCandidate {
            node_id: "entry-a".into(),
            region: "cn".into(),
            rtt_ms: 12.0,
            jitter_ms: 1.0,
            loss_pct: 0.0,
            healthy: true,
            carrier_group: None,
        }];
        let exits_initial = vec![
            GameRouteCandidate {
                node_id: "exit-1".into(),
                region: "jp".into(),
                rtt_ms: 40.0,
                jitter_ms: 1.0,
                loss_pct: 0.0,
                healthy: true,
                carrier_group: None,
            },
            GameRouteCandidate {
                node_id: "exit-2".into(),
                region: "jp".into(),
                rtt_ms: 55.0,
                jitter_ms: 1.0,
                loss_pct: 0.0,
                healthy: true,
                carrier_group: None,
            },
        ];
        let s0 = selector
            .select(&entry_pref, &rust_def, &entries, &exits_initial, false)
            .unwrap();
        assert_eq!(s0.exit_node_id, "exit-1");

        // Challenger exit-2 beats exit-1 by 25 ms for 5 consecutive windows during an active match -> MUST stay pinned!
        let mut exits_better = exits_initial.clone();
        exits_better[1].rtt_ms = 15.0;
        for _ in 0..5 {
            let s = selector
                .select(&entry_pref, &rust_def, &entries, &exits_better, true)
                .unwrap();
            assert_eq!(s.exit_node_id, "exit-1");
            assert!(s.match_pinned);
        }
    }

    #[test]
    fn adaptive_fec_integrates_rs_parity_4_2_and_control_messages_roundtrip() {
        let mut ctrl = AdaptiveFecController::new();
        assert_eq!(ctrl.current_decision().policy, GameFecPolicy::Off);

        // Tier 1: 0.2..1% -> XorParity(6)
        let tier1 = AdaptiveWindowSample {
            loss_pct: 0.5,
            burst_loss_detected: false,
            pps: 600.0,
            rtt_inflation_ms: 1.0,
            has_independent_second_path: false,
        };
        for _ in 0..3 {
            ctrl.observe_window(tier1);
        }
        assert_eq!(ctrl.current_decision().policy, GameFecPolicy::XorParity(6));

        // Tier 2: 1..3% -> RsParity(4, 2) surviving 2-packet bursts at 50% overhead!
        let tier2 = AdaptiveWindowSample {
            loss_pct: 2.0,
            burst_loss_detected: false,
            pps: 600.0,
            rtt_inflation_ms: 1.0,
            has_independent_second_path: false,
        };
        for _ in 0..3 {
            ctrl.observe_window(tier2);
        }
        let d2 = ctrl.current_decision();
        assert_eq!(d2.policy, GameFecPolicy::RsParity { k: 4, r: 2 });
        assert_eq!(d2.wire_mode, GameFecMode::RsParity { k: 4, r: 2 });

        // Control message wire roundtrips for RsParity, RegisterBackupPeer, and DownlinkTelemetry.
        let set_rs = GameControlMsg::SetDownlinkFec {
            session_id: 42,
            policy: GameFecPolicy::RsParity { k: 4, r: 2 },
        };
        assert_eq!(
            GameControlMsg::decode(&set_rs.encode().unwrap()).unwrap(),
            set_rs
        );
        let reg_bp = GameControlMsg::RegisterBackupPeer {
            session_id: 42,
            backup_peer: Some("198.51.100.7:19443".parse().unwrap()),
        };
        assert_eq!(
            GameControlMsg::decode(&reg_bp.encode().unwrap()).unwrap(),
            reg_bp
        );
        let reg_self_bp = GameControlMsg::RegisterBackupPeer {
            session_id: 42,
            backup_peer: None,
        };
        assert_eq!(
            GameControlMsg::decode(&reg_self_bp.encode().unwrap()).unwrap(),
            reg_self_bp
        );
        let tele = GameControlMsg::DownlinkTelemetry {
            session_id: 42,
            telemetry: DownlinkTelemetryV1::from_sample(tier2),
        };
        assert_eq!(
            GameControlMsg::decode(&tele.encode().unwrap()).unwrap(),
            tele
        );
    }

    #[tokio::test]
    async fn codex_p1_15_address_dependent_filtering_nat_and_spoofed_origin_never_fake_full_cone() {
        use parking_lot::Mutex;
        use std::collections::HashSet;

        // 4-socket loopback STUN server behind a stateful Address-Dependent Filtering NAT simulator:
        // The NAT records every `(client_local_addr, server_ip)` contacted outbound and ONLY permits
        // inbound replies from `(client_local_addr, reply_src_ip)` if that exact `reply_src_ip` was
        // previously contacted by that exact `client_local_addr`!
        let s_primary = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let p1 = s_primary.local_addr().unwrap();
        let s_alt_port = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let p2 = s_alt_port.local_addr().unwrap();
        let s_alt_ip_same_port = Arc::new(
            UdpSocket::bind(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                p1.port(),
            ))
            .await
            .unwrap(),
        );
        let s_alt_ip_alt_port = Arc::new(
            UdpSocket::bind(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                p2.port(),
            ))
            .await
            .unwrap(),
        );
        let other_addr = s_alt_ip_alt_port.local_addr().unwrap();
        let mapped_eim = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)), 51000);

        let pinholes: Arc<Mutex<HashSet<(SocketAddr, IpAddr)>>> =
            Arc::new(Mutex::new(HashSet::new()));
        // Flag to also simulate a broken STUN server replying from primary IP:port despite CHANGE-REQUEST!
        let broken_same_src = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let sp = Arc::clone(&s_primary);
        let sa_port = Arc::clone(&s_alt_port);
        let sa_both = Arc::clone(&s_alt_ip_alt_port);
        let ph1 = Arc::clone(&pinholes);
        let bss = Arc::clone(&broken_same_src);
        let t1 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, src)) = sp.recv_from(&mut buf).await {
                if n < 20 {
                    continue;
                }
                // Outbound packet to primary IP (127.0.0.1) opens pinhole for 127.0.0.1 ONLY!
                ph1.lock().insert((src, p1.ip()));
                let mut txn = [0u8; 12];
                txn.copy_from_slice(&buf[8..20]);
                let mut change_ip = false;
                let mut change_port = false;
                if n >= 28 && u16::from_be_bytes([buf[20], buf[21]]) == STUN_ATTR_CHANGE_REQUEST {
                    let flags = u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]);
                    change_ip = (flags & 0x04) != 0;
                    change_port = (flags & 0x02) != 0;
                }
                if change_ip || change_port {
                    if bss.load(Ordering::Relaxed) {
                        // Broken server ignores CHANGE-REQUEST and replies from primary IP:port!
                        let resp =
                            build_stun_binding_response(txn, mapped_eim, Some(p1), Some(other_addr));
                        let _ = sp.send_to(&resp, src).await;
                        continue;
                    }
                    let reply_ip = if change_ip { other_addr.ip() } else { p1.ip() };
                    // Address-Dependent NAT check: drop unless `src` previously contacted `reply_ip`!
                    if !ph1.lock().contains(&(src, reply_ip)) {
                        continue;
                    }
                    let resp = build_stun_binding_response(
                        txn,
                        mapped_eim,
                        Some(if change_ip { other_addr } else { p2 }),
                        Some(other_addr),
                    );
                    if change_ip {
                        let _ = sa_both.send_to(&resp, src).await;
                    } else {
                        let _ = sa_port.send_to(&resp, src).await;
                    }
                    continue;
                }
                let resp = build_stun_binding_response(txn, mapped_eim, Some(p1), Some(other_addr));
                let _ = sp.send_to(&resp, src).await;
            }
        });

        let s_alt_same = Arc::clone(&s_alt_ip_same_port);
        let ph2 = Arc::clone(&pinholes);
        let t2 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, src)) = s_alt_same.recv_from(&mut buf).await {
                if n < 20 {
                    continue;
                }
                // Contacting AltIP (127.0.0.2) opens an address-dependent pinhole for 127.0.0.2!
                ph2.lock().insert((src, other_addr.ip()));
                let mut txn = [0u8; 12];
                txn.copy_from_slice(&buf[8..20]);
                let resp =
                    build_stun_binding_response(txn, mapped_eim, None, Some(other_addr));
                let _ = s_alt_same.send_to(&resp, src).await;
            }
        });

        // 1. Two-socket `probe_stun_nat_behavior` MUST detect EIM + AddressDependent (NOT Full-Cone!).
        let rep = probe_stun_nat_behavior(p1, Duration::from_millis(80))
            .await
            .unwrap();
        assert!(rep.rfc5780_supported);
        assert_eq!(rep.mapping, StunMappingBehavior::EndpointIndependent);
        assert_eq!(
            rep.filtering,
            StunFilteringBehavior::AddressDependent,
            "Address-Dependent Filtering NAT MUST NOT be contaminated by Mapping probes to AltIP!"
        );
        assert!(
            !rep.is_full_cone_verified,
            "Address-Dependent Filtering NAT MUST report is_full_cone_verified == false!"
        );

        // 2. Single-socket `probe_stun_nat_behavior_on_socket` also runs Filtering BEFORE Mapping
        //    so it ALSO accurately detects AddressDependent!
        let single_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rep_single =
            probe_stun_nat_behavior_on_socket(&single_sock, p1, Duration::from_millis(80))
                .await
                .unwrap();
        assert_eq!(rep_single.mapping, StunMappingBehavior::EndpointIndependent);
        assert_eq!(rep_single.filtering, StunFilteringBehavior::AddressDependent);
        assert!(!rep_single.is_full_cone_verified);

        // 3. Broken STUN server replying from primary IP:port despite CHANGE-REQUEST(IP+Port)
        //    MUST be rejected by strict source verification (NOT falsely verified as Full-Cone)!
        broken_same_src.store(true, Ordering::Relaxed);
        let rep_spoof = probe_stun_nat_behavior(p1, Duration::from_millis(60))
            .await
            .unwrap();
        assert_eq!(
            rep_spoof.filtering,
            StunFilteringBehavior::AddressAndPortDependent
        );
        assert!(!rep_spoof.is_full_cone_verified);

        t1.abort();
        t2.abort();
    }

    #[test]
    fn codex_r3_p1_4_adaptive_and_resolve_never_emit_unrequested_rs_or_staggered() {
        // Client supports ONLY XOR FEC (no RS, no DualPath, no StaggeredBurst).
        let xor_only = GAME_FEAT_XOR_FEC;
        let mut ctrl = AdaptiveFecController::with_capabilities(xor_only);

        // Tier 2 (2.0% loss, 3 windows): MUST fall back to XorParity(4), NEVER RsParity!
        let tier2 = AdaptiveWindowSample {
            loss_pct: 2.0,
            burst_loss_detected: false,
            pps: 600.0,
            rtt_inflation_ms: 1.0,
            has_independent_second_path: false,
        };
        for _ in 0..3 {
            ctrl.observe_window(tier2);
        }
        assert_eq!(ctrl.current_decision().policy, GameFecPolicy::XorParity(4));
        assert_eq!(
            GameFecPolicy::Adaptive
                .resolve_effective_downlink(&ctrl, false, xor_only)
                .unwrap(),
            (GameFecPolicy::XorParity(4), GameFecMode::XorParity { group_size: 4 })
        );

        // Tier 3 (4.0% loss / burst, no second path, no staggered cap): MUST fall back to Off!
        let tier3 = AdaptiveWindowSample {
            loss_pct: 4.5,
            burst_loss_detected: true,
            pps: 600.0,
            rtt_inflation_ms: 1.0,
            has_independent_second_path: false,
        };
        for _ in 0..3 {
            ctrl.observe_window(tier3);
        }
        assert_eq!(ctrl.current_decision().policy, GameFecPolicy::Off);
        assert_eq!(
            GameFecPolicy::Adaptive
                .resolve_effective_downlink(&ctrl, false, xor_only)
                .unwrap(),
            (GameFecPolicy::Off, GameFecMode::Off)
        );

        // Explicit RsParity / StaggeredBurst / DualPathRace policies also obey negotiated caps!
        let full_ctrl = AdaptiveFecController::new();
        assert_eq!(
            GameFecPolicy::RsParity { k: 4, r: 2 }
                .resolve_effective_downlink(&full_ctrl, false, xor_only)
                .unwrap(),
            (GameFecPolicy::XorParity(4), GameFecMode::XorParity { group_size: 4 })
        );
        assert_eq!(
            GameFecPolicy::RsParity { k: 4, r: 2 }
                .resolve_effective_downlink(&full_ctrl, false, 0)
                .unwrap(),
            (GameFecPolicy::Off, GameFecMode::Off)
        );
        assert_eq!(
            GameFecPolicy::StaggeredBurst { stagger_ms: 4 }
                .resolve_effective_downlink(&full_ctrl, false, xor_only)
                .unwrap(),
            (GameFecPolicy::Off, GameFecMode::Off)
        );
        assert_eq!(
            GameFecPolicy::DualPathRace
                .resolve_effective_downlink(&full_ctrl, false, xor_only | GAME_FEAT_DUAL_PATH)
                .unwrap(),
            (GameFecPolicy::Off, GameFecMode::Off)
        );
    }

    #[tokio::test]
    async fn codex_r3_p1_7_rfc5780_exact_other_addr_and_response_origin_verification() {
        // Test exact RFC 5780 §4.4 source endpoint & RESPONSE-ORIGIN checks:
        // - mode 0: Test II replies from a DIFFERENT IP & port, NOT the advertised `other_addr` -> MUST reject!
        // - mode 1: Test III replies from primary IP & WRONG port (!= other_addr.port()) -> MUST reject!
        // - mode 2: Test II replies from exact `other_addr`, BUT `RESPONSE-ORIGIN` mismatches `src` -> MUST reject!
        // - mode 3: Test I has mismatched `RESPONSE-ORIGIN` -> MUST report Unknown!
        let s_primary = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let p1 = s_primary.local_addr().unwrap();
        let s_alt_port = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let p2 = s_alt_port.local_addr().unwrap();
        let s_wrong_port = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let p_wrong = s_wrong_port.local_addr().unwrap();
        let s_alt_ip_same_port = Arc::new(
            UdpSocket::bind(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                p1.port(),
            ))
            .await
            .unwrap(),
        );
        let s_alt_ip_alt_port = Arc::new(
            UdpSocket::bind(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                p2.port(),
            ))
            .await
            .unwrap(),
        );
        let s_wrong_ip_alt_port = Arc::new(
            UdpSocket::bind(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)),
                p_wrong.port(),
            ))
            .await
            .unwrap(),
        );
        let other_addr = s_alt_ip_alt_port.local_addr().unwrap();
        let mapped_eim = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88)), 53000);
        let mode = Arc::new(AtomicU16::new(0));

        let sp = Arc::clone(&s_primary);
        let sa_both = Arc::clone(&s_alt_ip_alt_port);
        let s_wrong_ip = Arc::clone(&s_wrong_ip_alt_port);
        let s_wrong_p = Arc::clone(&s_wrong_port);
        let mode_p = Arc::clone(&mode);
        let t1 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, src)) = sp.recv_from(&mut buf).await {
                if n < 20 {
                    continue;
                }
                let mut txn = [0u8; 12];
                txn.copy_from_slice(&buf[8..20]);
                let mut change_ip = false;
                let mut change_port = false;
                if n >= 28 && u16::from_be_bytes([buf[20], buf[21]]) == STUN_ATTR_CHANGE_REQUEST {
                    let flags = u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]);
                    change_ip = (flags & 0x04) != 0;
                    change_port = (flags & 0x02) != 0;
                }
                let m = mode_p.load(Ordering::Relaxed);
                if change_ip || change_port {
                    match m {
                        0 if change_ip => {
                            // Wrong alternate IP/port (127.0.0.3:p_wrong != other_addr)!
                            let resp = build_stun_binding_response(
                                txn,
                                mapped_eim,
                                Some(s_wrong_ip.local_addr().unwrap()),
                                Some(other_addr),
                            );
                            let _ = s_wrong_ip.send_to(&resp, src).await;
                        }
                        1 if !change_ip && change_port => {
                            // Wrong alternate port on primary IP (p_wrong != other_addr.port())!
                            let resp = build_stun_binding_response(
                                txn,
                                mapped_eim,
                                Some(p_wrong),
                                Some(other_addr),
                            );
                            let _ = s_wrong_p.send_to(&resp, src).await;
                        }
                        2 if change_ip => {
                            // Right source socket `other_addr`, but spoofed RESPONSE-ORIGIN == primary!
                            let resp = build_stun_binding_response(
                                txn,
                                mapped_eim,
                                Some(p1),
                                Some(other_addr),
                            );
                            let _ = sa_both.send_to(&resp, src).await;
                        }
                        _ => {}
                    }
                    continue;
                }
                let origin = if m == 3 { other_addr } else { p1 };
                let resp = build_stun_binding_response(txn, mapped_eim, Some(origin), Some(other_addr));
                let _ = sp.send_to(&resp, src).await;
            }
        });

        let s_alt_same = Arc::clone(&s_alt_ip_same_port);
        let t2 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, src)) = s_alt_same.recv_from(&mut buf).await {
                if n < 20 {
                    continue;
                }
                let mut txn = [0u8; 12];
                txn.copy_from_slice(&buf[8..20]);
                let resp = build_stun_binding_response(
                    txn,
                    mapped_eim,
                    Some(s_alt_same.local_addr().unwrap()),
                    Some(other_addr),
                );
                let _ = s_alt_same.send_to(&resp, src).await;
            }
        });

        // Mode 0: Wrong alternate IP/port on Test II -> MUST NOT verify Full-Cone!
        mode.store(0, Ordering::Relaxed);
        let r0 = probe_stun_nat_behavior(p1, Duration::from_millis(60))
            .await
            .unwrap();
        assert_eq!(r0.filtering, StunFilteringBehavior::AddressAndPortDependent);
        assert!(!r0.is_full_cone_verified);

        // Mode 1: Wrong alternate port on Test III -> MUST NOT classify as AddressDependent!
        mode.store(1, Ordering::Relaxed);
        let r1 = probe_stun_nat_behavior(p1, Duration::from_millis(60))
            .await
            .unwrap();
        assert_eq!(r1.filtering, StunFilteringBehavior::AddressAndPortDependent);
        assert!(!r1.is_full_cone_verified);

        // Mode 2: Exact `other_addr` src, but mismatched `RESPONSE-ORIGIN` -> MUST reject!
        mode.store(2, Ordering::Relaxed);
        let r2 = probe_stun_nat_behavior(p1, Duration::from_millis(60))
            .await
            .unwrap();
        assert_eq!(r2.filtering, StunFilteringBehavior::AddressAndPortDependent);
        assert!(!r2.is_full_cone_verified);

        // Mode 3: Test I mismatched `RESPONSE-ORIGIN` -> MUST fail cleanly as Unknown!
        mode.store(3, Ordering::Relaxed);
        let r3 = probe_stun_nat_behavior(p1, Duration::from_millis(60))
            .await
            .unwrap();
        assert!(!r3.rfc5780_supported);
        assert_eq!(r3.mapping, StunMappingBehavior::Unknown);
        assert_eq!(r3.filtering, StunFilteringBehavior::Unknown);
        assert!(!r3.is_full_cone_verified);

        t1.abort();
        t2.abort();
    }

    #[test]
    fn codex_r3_p1_8_fragmentation_safe_payload_covers_inline_ipv6_and_rs_framing() {
        // Hard worst-case PPPoE underlay budget: 1492 B - 80 B outer IPv6/UDP/WG - 48 B inner IPv6/UDP = 1364 B.
        let pppoe_budget = PPPOE_UNDERLAY_MTU - (40 + 8 + 32) - (40 + 8);
        assert_eq!(pppoe_budget, 1364);
        assert_eq!(GAME_MAX_FRAGMENTATION_SAFE_PAYLOAD, 1312);
        assert_eq!(GAME_DEFAULT_SAFE_MAX_PAYLOAD, 1312);

        let max_pppoe =
            compute_game_max_payload_for_path_mtu(PPPOE_UNDERLAY_MTU, 1420, true, true, 0).unwrap();
        assert_eq!(max_pppoe, GAME_MAX_FRAGMENTATION_SAFE_PAYLOAD);
        assert!(
            GAME_UDP_FIXED_OVERHEAD
                + GAME_UDP_INLINE_IPV6_OVERHEAD
                + GAME_RS_PARITY_EXTRA_OVERHEAD
                + max_pppoe
                <= pppoe_budget,
            "header(27) + inline_ipv6(19) + rs_shard_hdr(6) + max_payload MUST fit <= pppoe_budget"
        );

        // Verify an ACTUAL encoded Inline IPv6 + RS(4,2) frame carrying `GAME_MAX_FRAGMENTATION_SAFE_PAYLOAD`
        // (1312 B) fits <= 1364 B worst-case PPPoE budget!
        let mut enc = GameFecEncoder::new(GameFecMode::rs_parity(4, 2).unwrap()).unwrap();
        let payload = vec![0x7Au8; GAME_MAX_FRAGMENTATION_SAFE_PAYLOAD];
        let frames = enc.encode_packet(&payload).unwrap();
        let v6_dst: SocketAddr = "[2001:db8::99]:27015".parse().unwrap();
        let wire = encode_game_udp_inline(0x1234_5678_9ABC_DEF0, v6_dst, &frames[0]).unwrap();
        assert_eq!(wire.len(), pppoe_budget);
        assert!(wire.len() <= pppoe_budget);

        // Explicit 1500 B Ethernet path MTU budget: `1500 - 128 = 1372 B` -> 1320 B fits 1500 B.
        let eth_budget = STANDARD_UNDERLAY_MTU - (40 + 8 + 32) - (40 + 8);
        let max_eth = compute_game_max_payload(1420, true, true, 0).unwrap();
        assert_eq!(max_eth, 1320);
        assert!(
            GAME_UDP_FIXED_OVERHEAD
                + GAME_UDP_INLINE_IPV6_OVERHEAD
                + GAME_RS_PARITY_EXTRA_OVERHEAD
                + max_eth
                <= eth_budget
        );
    }

    #[test]
    fn mhgs1_l7_fragmentation_handles_1300b_valve_sdr_within_1280_overlay_mtu() {
        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let sid = 0x0102_0304_0506_0708u64;
        let dst: SocketAddr = "103.10.124.45:27015".parse().unwrap();

        // 1. Small 200B game tick packet -> <= 1232 B fast path returns None (zero overhead).
        let small_mhg1 = enc.encode_packet(&vec![0x33u8; 200]).unwrap();
        let small_wire = encode_game_udp_inline(sid, dst, &small_mhg1[0]).unwrap();
        assert!(small_wire.len() <= GAME_OVERLAY_MAX_UDP_WIRE_BYTES);
        assert!(
            encode_game_udp_fragments(&small_wire, GAME_OVERLAY_MAX_UDP_WIRE_BYTES, 1).is_none()
        );

        // 2. Real Dota 2 / CS2 1300B Valve SDR packet -> 1334 B wire frame splits into 2 <= 1232 B fragments.
        let sdr_payload: Vec<u8> = (0..1300).map(|i| (i & 0xFF) as u8).collect();
        let big_mhg1 = enc.encode_packet(&sdr_payload).unwrap();
        let big_wire = encode_game_udp_inline(sid, dst, &big_mhg1[0]).unwrap();
        assert_eq!(big_wire.len(), 1334);
        let frags =
            encode_game_udp_fragments(&big_wire, GAME_OVERLAY_MAX_UDP_WIRE_BYTES, 42).unwrap();
        assert_eq!(frags.len(), 2);
        for f in &frags {
            assert!(f.len() <= GAME_OVERLAY_MAX_UDP_WIRE_BYTES);
        }

        // 3. Reassemble out-of-order + duplicate chunk cleanly.
        let mut reasm = GameUdpFragmentReassembler::new();
        let now = Instant::now();
        let f1 = decode_game_udp_frame(&frags[1]).unwrap();
        assert_eq!(f1.session_id, sid);
        let GameUdpFrameBody::Fragment {
            frag_id: id1,
            frag_idx: idx1,
            frag_total: tot1,
            chunk: c1,
        } = f1.body
        else {
            panic!("expected Fragment");
        };
        assert!(reasm.ingest(id1, idx1, tot1, c1, now).is_none());
        // Duplicate chunk 1 is idempotent.
        assert!(reasm.ingest(id1, idx1, tot1, c1, now).is_none());

        let f0 = decode_game_udp_frame(&frags[0]).unwrap();
        let GameUdpFrameBody::Fragment {
            frag_id: id0,
            frag_idx: idx0,
            frag_total: tot0,
            chunk: c0,
        } = f0.body
        else {
            panic!("expected Fragment");
        };
        let full = reasm
            .ingest(id0, idx0, tot0, c0, now)
            .expect("complete reassembly");
        assert_eq!(full, big_wire);

        // 4. Stale incomplete fragment expires cleanly after 500ms TTL.
        assert!(reasm.ingest(99, 0, 2, b"part0", now).is_none());
        assert!(
            reasm
                .ingest(99, 1, 2, b"part1", now + Duration::from_millis(600))
                .is_none()
        );
    }
}
