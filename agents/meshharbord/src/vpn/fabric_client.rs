// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Self-contained HarborFabric (`fabricd`) Unix Domain Socket `v1` client bridge.
//!
//! Speaks HarborFabric's exact HTTP/1.1 JSON-over-UDS `v1` control-plane protocol directly
//! over `tokio::net::UnixStream` (zero `reqwest` usage for FR-135 compliance, zero external
//! crate dependencies, and `#![forbid(unsafe_code)]`).
//!
//! # Architecture & Safety Invariants
//! - **Strict Policy vs Mechanism Separation**: `meshharbord` retains all VPN authentication,
//!   user grants, Mihomo routing, and topology decisions locally. Only explicit L4 reachability
//!   declarations (`allowed_targets`, `allowed_peers`, `eligible_links`) and L4 forwarding
//!   intents are sent to `fabricd`.
//! - **100% Graceful Fallback (Zero SPOF)**: On non-Unix platforms (Windows), non-Linux hosts
//!   without an explicit socket override, or Linux/OpenWrt hosts where `/run/harbor-fabric/fabricd.sock`
//!   is absent or unreachable, [`FabricClientHandle::detect_and_connect`] returns `None` cleanly
//!   so `meshharbord` continues running on its built-in relay with zero errors.

#![forbid(unsafe_code)]

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// HarborFabric control-plane wire protocol version.
pub const PROTOCOL_VERSION: &str = "v1";

/// Default Linux Unix Domain Socket path exposed by `fabricd`.
pub const DEFAULT_SOCKET_PATH: &str = "/run/harbor-fabric/fabricd.sock";

/// Default local Unix Domain Socket path for attaching established trunk data streams (§3.9).
pub const DEFAULT_TRUNK_DATA_SOCKET_PATH: &str = "/run/harbor-fabric/trunk-data.sock";

/// Default URI form of the local trunk data attachment socket (§3.9).
pub const DEFAULT_TRUNK_DATA_SOCKET_URI: &str = "unix:///run/harbor-fabric/trunk-data.sock";

/// Default TCP port for inter-node `fabric-trunk` admission (§3.2).
pub const DEFAULT_TRUNK_PORT: u16 = 27443;

/// Maximum number of parallel trunk TCP lanes in a bundle (§3.4).
pub const MAX_TRUNK_LANES: u8 = 8;

/// Maximum number of physical trunk edges (hops) in one path (§3.4).
pub const MAX_TRUNK_HOPS: usize = 4;

/// Maximum length of a canonical trunk `service_tag` (e.g. `"mh.cp.v3"`).
pub const MAX_SERVICE_TAG_LEN: usize = 64;

/// Maximum Unix Domain Socket path length accepted for local service targets / attach endpoints.
const MAX_UNIX_SOCKET_PATH_LEN: usize = 104;

/// Business identifier registered by `meshharbord` with `fabricd`.
pub const DEFAULT_BUSINESS_ID: &str = "meshharbord";

/// Human-readable display name registered with `fabricd`.
pub const DEFAULT_DISPLAY_NAME: &str = "MeshHarbor VPN Daemon";

/// Environment variable overriding the local `fabricd` Unix Domain Socket path.
pub const ENV_FABRIC_SOCKET: &str = "MESHHARBOR_FABRIC_SOCKET";

/// Environment variable disabling HarborFabric integration when set to a truthy value (`1`, `true`, `yes`, `on`).
pub const ENV_FABRIC_DISABLED: &str = "MESHHARBOR_FABRIC_DISABLED";

/// Optional authentication token sent in `RegisterBusinessRequest.auth_token` and `X-Fabric-Token`.
pub const ENV_FABRIC_TOKEN: &str = "MESHHARBOR_FABRIC_TOKEN";

/// Canonical HTTP header carrying the HarborFabric business authentication token.
pub const HEADER_FABRIC_TOKEN: &str = "X-Fabric-Token";

/// Maximum HTTP/1.1 header section size (64 KiB, matching `fabric-proto`).
pub const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Maximum HTTP/1.1 JSON response body size (4 MiB, matching `fabric-proto`).
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Maximum `route_id` length accepted by `fabricd`.
pub const MAX_ROUTE_ID_LEN: usize = 128;

/// Default bounded connect + I/O timeout for local Unix-socket RPCs.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(3);

/// Validates that a `route_id` safely round-trips through `DELETE /v1/routes/{route_id}`
/// without path-segment ambiguity (`1..=128` ASCII `[a-zA-Z0-9._:-]`, rejecting `.`, `..`,
/// `/`, `?`, `#`, whitespace). Matches `fabric_proto::is_valid_route_id` byte-for-byte.
pub fn is_valid_route_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ROUTE_ID_LEN
        && id != "."
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Validates that a HarborFabric control-plane resource identifier (`interface_id`,
/// `peer_id`, `route_id`, etc.) safely round-trips through REST path segments.
/// Matches `fabric_proto::is_valid_resource_id` byte-for-byte.
pub fn is_valid_resource_id(id: &str) -> bool {
    is_valid_route_id(id)
}

/// Validates a canonical trunk `service_tag` (`1..=64` ASCII `[a-z0-9._-]`, starting and ending
/// with `[a-z0-9]`, rejecting `..`, `:`, `/`, whitespace, wildcards, and arbitrary `host:port`).
/// Matches `fabric_proto::trunk::is_valid_service_tag` byte-for-byte.
pub fn is_valid_service_tag(tag: &str) -> bool {
    let bytes = tag.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SERVICE_TAG_LEN {
        return false;
    }
    if tag.contains("..") {
        return false;
    }
    let is_alnum_lower = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum_lower(bytes[0]) || !is_alnum_lower(bytes[bytes.len() - 1]) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| is_alnum_lower(b) || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates a 128-bit hex identifier (32 hex chars, e.g. `bundle_id`/`flow_id`).
pub fn is_valid_hex_128(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validates a 256-bit hex digest (64 hex chars, e.g. `channel_binding_hex`/`manifest_hash_hex`).
pub fn is_valid_hex_256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Strictly validates a trunk `attach_endpoint` URI returned by `fabricd`.
///
/// Enforces:
/// - `unix://` scheme only (NEVER remote `tcp://` or arbitrary hosts)
/// - Clean absolute path without NUL/CR/LF or `.`/`..` traversal segments
/// - Strictly contained under `/run/harbor-fabric` or the configured `fabricd` control socket directory
pub fn validate_trunk_attach_endpoint(
    attach_endpoint: &str,
    configured_control_socket: &std::path::Path,
) -> Result<PathBuf, FabricClientError> {
    let Some(raw_path) = attach_endpoint.strip_prefix("unix://") else {
        return Err(FabricClientError::InvalidRequest(format!(
            "trunk attach_endpoint must use unix:// scheme: {attach_endpoint:?}"
        )));
    };
    if !raw_path.starts_with('/')
        || raw_path.len() < 2
        || raw_path.len() > MAX_UNIX_SOCKET_PATH_LEN
        || raw_path
            .bytes()
            .any(|b| b == 0 || b == b'\r' || b == b'\n')
    {
        return Err(FabricClientError::InvalidRequest(format!(
            "invalid trunk attach_endpoint socket path: {raw_path:?}"
        )));
    }
    let path = PathBuf::from(raw_path);
    let mut saw_root = false;
    let mut normal_count = 0usize;
    for comp in path.components() {
        match comp {
            std::path::Component::RootDir => saw_root = true,
            std::path::Component::Normal(_) => normal_count += 1,
            _ => {
                return Err(FabricClientError::InvalidRequest(format!(
                    "trunk attach_endpoint contains disallowed path component: {raw_path:?}"
                )));
            }
        }
    }
    if !saw_root || normal_count < 2 {
        return Err(FabricClientError::InvalidRequest(format!(
            "trunk attach_endpoint must reside inside a dedicated socket directory: {raw_path:?}"
        )));
    }
    let default_dir = std::path::Path::new("/run/harbor-fabric");
    let configured_dir = configured_control_socket.parent();
    let in_default_dir = path.starts_with(default_dir);
    let in_configured_dir = configured_dir
        .filter(|d| d.is_absolute() && *d != std::path::Path::new("/"))
        .is_some_and(|d| path.starts_with(d));
    if !in_default_dir && !in_configured_dir {
        return Err(FabricClientError::InvalidRequest(format!(
            "trunk attach_endpoint {raw_path:?} is outside approved HarborFabric socket directories"
        )));
    }
    Ok(path)
}

fn sanitize_route_segment(raw: &str, max_len: usize, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    let mut prev_dash = false;
    for b in raw.bytes() {
        let mapped = if b.is_ascii_alphanumeric() || b == b'_' {
            Some(b as char)
        } else {
            Some('-')
        };
        if let Some(ch) = mapped {
            if ch == '-' {
                if out.is_empty() || prev_dash {
                    continue;
                }
                prev_dash = true;
            } else {
                prev_dash = false;
            }
            if out.len() >= max_len {
                break;
            }
            out.push(ch);
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        fallback.to_owned()
    } else {
        out
    }
}

/// Build a deterministic, destination-specific HarborFabric `route_id` that strictly passes
/// [`is_valid_route_id`] for arbitrary inputs (`<prefix>-<sanitized_node_id>-<sha256_hex_8>`).
pub fn deterministic_route_id(prefix: &str, node_id: &str, target_addr: &str) -> String {
    let safe_prefix = sanitize_route_segment(prefix, 24, "mh");
    let safe_node = sanitize_route_segment(node_id, 48, "node");
    let mut hasher = Sha256::new();
    hasher.update(prefix.as_bytes());
    hasher.update([0u8]);
    hasher.update(node_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(target_addr.as_bytes());
    let digest = hasher.finalize();
    let hash8 = hex::encode(&digest[..4]);
    let id = format!("{safe_prefix}-{safe_node}-{hash8}");
    debug_assert!(is_valid_route_id(&id));
    id
}

/// Snapshot of a live L4 forwarding route currently active in local `fabricd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveFabricRoute {
    pub route_id: String,
    pub protocol: L4Protocol,
    pub target_node_id: String,
    pub target_addr: String,
    pub local_listen_addr: SocketAddr,
    pub kernel_fastpath: bool,
}

/// Summary of a declarative route reconciliation pass against `fabricd`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub kept: usize,
    pub registered: usize,
    pub updated: usize,
    pub unregistered: usize,
    pub failed: usize,
}

// ============================================================================
// Wire-exact HarborFabric `v1` DTOs
// ============================================================================

/// Transport protocol for a registered L4 forwarding route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum L4Protocol {
    #[default]
    Tcp,
    Udp,
}

/// L4 payload directionality on an established TCP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StreamDirection {
    #[default]
    Bidirectional,
    UnidirectionalOutbound,
    UnidirectionalInbound,
}

/// Directionality of a caller-declared link between two logical nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LinkDirection {
    #[default]
    Unidirectional,
    Bidirectional,
}

/// Network reachability scope declared by the caller for a link or route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NetworkScope {
    PrivateIntranet,
    #[default]
    PublicInternet,
    ReverseTunnel,
}

/// Traffic latency / throughput sensitivity class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrafficClass {
    Control,
    #[default]
    Interactive,
    RealtimeUdp,
    Bulk,
}

/// Preferred L4 forwarding dataplane execution mode for a registered route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RouteDataplaneMode {
    #[default]
    Auto,
    Splice,
    Userspace,
    NftOffload,
    UdpBatch,
}

/// Physical VPS carrier billing mode applied to wire bytes accounted by `fabricd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CarrierBillingMode {
    #[default]
    Bidirectional2x,
    EgressOnly,
    IngressOnly,
    MaxDirection,
    SingleLegEgress,
    SingleLegBidirectional,
}

/// Carrier Backbone routing enforcement mode exposed by `GET /v1/routing/table`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RoutingEnforcementMode {
    #[default]
    Disabled,
    Advisory,
    Enforce,
}

/// Physical carrier tier classification for an authorized neighbor or FIB path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CarrierTier {
    #[default]
    Tier1Cable,
    Tier2LocalIx,
    Tier3Backup,
}

/// Route-level carrier routing mode declared on `POST /v1/routes/register`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    #[default]
    AutoCarrier,
    ManualOverride,
}

impl RoutingMode {
    const fn is_auto_carrier(&self) -> bool {
        matches!(self, Self::AutoCarrier)
    }
}

const fn is_false(v: &bool) -> bool {
    !*v
}

/// Authorized direct carrier peer neighbor entry in [`FabricCarrierRoutingTable`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct AuthorizedNeighbor {
    #[serde(default)]
    pub peer_node_id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub forbidden_ips: Vec<String>,
    #[serde(default)]
    pub direction: Option<LinkDirection>,
    #[serde(default)]
    pub scope: Option<NetworkScope>,
    #[serde(default)]
    pub carrier_tier: CarrierTier,
    #[serde(default)]
    pub carrier_name: String,
    #[serde(default)]
    pub egress_if: Option<String>,
    #[serde(default)]
    pub base_rtt_ms: Option<f64>,
    #[serde(default)]
    pub priority: u32,
    #[serde(default)]
    pub backup_only: bool,
    #[serde(default)]
    pub probe_addr: Option<String>,
}

/// Single next-hop forwarding path entry in `fabricd`'s compiled Carrier FIB.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct FibPath {
    #[serde(default)]
    pub next_hop_node_id: String,
    #[serde(default)]
    pub next_hop_ip: String,
    #[serde(default)]
    pub egress_if: Option<String>,
    #[serde(default)]
    pub scope: NetworkScope,
    #[serde(default)]
    pub carrier_tier: CarrierTier,
    #[serde(default)]
    pub carrier_name: String,
    #[serde(default)]
    pub full_chain: Vec<String>,
    #[serde(default)]
    pub est_rtt_ms: Option<f64>,
    #[serde(default)]
    pub priority: u32,
    #[serde(default)]
    pub backup_only: bool,
    #[serde(default)]
    pub healthy: bool,
}

/// Compiled primary + backup forwarding entry for one destination carrier node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct FibEntry {
    #[serde(default)]
    pub dst_node_id: String,
    #[serde(default)]
    pub dst_ips: Vec<String>,
    #[serde(default)]
    pub primary: Option<FibPath>,
    #[serde(default)]
    pub backups: Vec<FibPath>,
}

/// Authoritative Carrier Backbone routing table returned by `GET /v1/routing/table`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct FabricCarrierRoutingTable {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub local_node_id: String,
    #[serde(default)]
    pub enforcement_mode: RoutingEnforcementMode,
    #[serde(default)]
    pub no_transit: bool,
    #[serde(default)]
    pub backup_only: bool,
    #[serde(default)]
    pub exempt_businesses: Vec<String>,
    #[serde(default)]
    pub authorized_neighbors: Vec<AuthorizedNeighbor>,
    #[serde(default)]
    pub fib: std::collections::BTreeMap<String, FibEntry>,
    #[serde(default)]
    pub default_route: Option<FibEntry>,
    /// Full set of known carrier backbone node IPs/CIDRs (including unidirectional
    /// carrier nodes absent from reachable `fib` entries).
    #[serde(default)]
    pub known_backbone_ips: Vec<String>,
    /// Local node's own known IPs/CIDRs (including NAT/EIP addresses absent from local NICs).
    #[serde(default, alias = "local_ips")]
    pub local_self_ips: Vec<String>,
}

/// Caller-declared authorized link connecting `from_node` and `to_node`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EligibleLink {
    pub from_node: String,
    pub to_node: String,
    #[serde(default)]
    pub direction: LinkDirection,
    #[serde(default)]
    pub scope: NetworkScope,
    pub endpoint: String,
    #[serde(default)]
    pub pinned_hops: Vec<String>,
}

const fn default_quota_share_pct() -> u8 {
    100
}

/// Declarative business registration sent to `POST /v1/businesses/register`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterBusinessRequest {
    pub business_id: String,
    pub display_name: String,
    pub auth_token: String,
    #[serde(default)]
    pub allowed_targets: Vec<String>,
    #[serde(default)]
    pub allowed_peers: Vec<String>,
    #[serde(default)]
    pub eligible_links: Vec<EligibleLink>,
    #[serde(default)]
    pub default_traffic_class: TrafficClass,
    #[serde(default = "default_quota_share_pct")]
    pub quota_share_pct: u8,
}

impl fmt::Debug for RegisterBusinessRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterBusinessRequest")
            .field("business_id", &self.business_id)
            .field("display_name", &self.display_name)
            .field(
                "auth_token",
                if self.auth_token.is_empty() {
                    &""
                } else {
                    &"[REDACTED]"
                },
            )
            .field("allowed_targets", &self.allowed_targets)
            .field("allowed_peers", &self.allowed_peers)
            .field("eligible_links", &self.eligible_links)
            .field("default_traffic_class", &self.default_traffic_class)
            .field("quota_share_pct", &self.quota_share_pct)
            .finish()
    }
}

impl RegisterBusinessRequest {
    pub fn new(
        business_id: impl Into<String>,
        display_name: impl Into<String>,
        auth_token: impl Into<String>,
    ) -> Self {
        Self {
            business_id: business_id.into(),
            display_name: display_name.into(),
            auth_token: auth_token.into(),
            allowed_targets: Vec::new(),
            allowed_peers: Vec::new(),
            eligible_links: Vec::new(),
            default_traffic_class: TrafficClass::Interactive,
            quota_share_pct: default_quota_share_pct(),
        }
    }
}

/// Lease returned by `POST /v1/businesses/register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterBusinessResponse {
    pub lease_id: String,
    pub ttl_secs: u64,
}

/// Keepalive lease renewal sent to `POST /v1/businesses/heartbeat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatRequest {
    pub business_id: String,
    pub lease_id: String,
}

/// Lease renewal response returned by `POST /v1/businesses/heartbeat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    pub lease_id: String,
    pub ttl_secs: u64,
    pub active_routes: usize,
}

/// Declarative L4 route forwarding intent sent to `POST /v1/routes/register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterRouteRequest {
    pub business_id: String,
    pub route_id: String,
    #[serde(default)]
    pub protocol: L4Protocol,
    #[serde(default)]
    pub source_node_id: Option<String>,
    pub target_node_id: String,
    pub target_addr: String,
    #[serde(default)]
    pub traffic_class: TrafficClass,
    #[serde(default)]
    pub link_direction: LinkDirection,
    #[serde(default)]
    pub stream_direction: StreamDirection,
    #[serde(default)]
    pub network_scope: NetworkScope,
    #[serde(default)]
    pub pin_hops: Vec<String>,
    #[serde(default)]
    pub eligible_links: Vec<EligibleLink>,
    #[serde(default)]
    pub bind_local: Option<SocketAddr>,
    #[serde(default)]
    pub pool_id: Option<String>,
    #[serde(default)]
    pub tunnel_id: Option<String>,
    #[serde(default)]
    pub source_allowlist: Vec<String>,
    #[serde(default)]
    pub dataplane_mode: RouteDataplaneMode,
    #[serde(default)]
    pub udp_workers: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_if: Option<String>,
    #[serde(default)]
    pub generation: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub operator_override: bool,
    #[serde(default, skip_serializing_if = "RoutingMode::is_auto_carrier")]
    pub routing_mode: RoutingMode,
}

impl RegisterRouteRequest {
    pub fn tcp(
        business_id: impl Into<String>,
        route_id: impl Into<String>,
        target_node_id: impl Into<String>,
        target_addr: impl Into<String>,
    ) -> Self {
        Self {
            business_id: business_id.into(),
            route_id: route_id.into(),
            protocol: L4Protocol::Tcp,
            source_node_id: None,
            target_node_id: target_node_id.into(),
            target_addr: target_addr.into(),
            traffic_class: TrafficClass::Interactive,
            link_direction: LinkDirection::Unidirectional,
            stream_direction: StreamDirection::Bidirectional,
            network_scope: NetworkScope::PublicInternet,
            pin_hops: Vec::new(),
            eligible_links: Vec::new(),
            bind_local: None,
            pool_id: None,
            tunnel_id: None,
            source_allowlist: Vec::new(),
            dataplane_mode: RouteDataplaneMode::Auto,
            udp_workers: None,
            egress_if: None,
            generation: 0,
            operator_override: false,
            routing_mode: RoutingMode::AutoCarrier,
        }
    }

    pub fn udp(
        business_id: impl Into<String>,
        route_id: impl Into<String>,
        target_node_id: impl Into<String>,
        target_addr: impl Into<String>,
    ) -> Self {
        Self {
            protocol: L4Protocol::Udp,
            traffic_class: TrafficClass::RealtimeUdp,
            ..Self::tcp(business_id, route_id, target_node_id, target_addr)
        }
    }

    /// Pin `fabricd`'s upstream socket for this route to an explicit Linux
    /// physical egress interface (`SO_BINDTODEVICE`). Blank values clear it.
    pub fn with_egress_if(mut self, egress_if: impl Into<String>) -> Self {
        let iface = egress_if.into();
        let trimmed = iface.trim();
        self.egress_if = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        };
        self
    }
}

/// Active local listener and resolved forwarding chain returned by `POST /v1/routes/register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterRouteResponse {
    pub route_id: String,
    pub local_listen_addr: SocketAddr,
    #[serde(default)]
    pub next_hop_addr: String,
    pub effective_chain: Vec<String>,
    pub kernel_fastpath: bool,
    pub direction: LinkDirection,
    pub scope: NetworkScope,
}

/// Optional ownership payload sent with `DELETE /v1/routes/{route_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnregisterRouteRequest {
    pub business_id: String,
    pub route_id: String,
}

/// Result returned by `DELETE /v1/routes/{route_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnregisterRouteResponse {
    pub route_id: String,
    pub removed: bool,
}

/// Compact summary of an active route entry returned by `GET /v1/routes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedFabricRoute {
    pub route_id: String,
    pub business_id: String,
    #[serde(default)]
    pub protocol: L4Protocol,
    #[serde(default)]
    pub target_node_id: String,
    #[serde(default)]
    pub target_addr: String,
    #[serde(default, alias = "bind_addr")]
    pub local_listen_addr: Option<SocketAddr>,
    #[serde(default)]
    pub kernel_fastpath: bool,
    #[serde(default)]
    pub persistent: bool,
    #[serde(default)]
    pub effective_chain: Vec<String>,
    /// Execution dataplane mode reported by `fabricd` `GET /v1/routes`
    /// (e.g. `"udp_batch"`, `"nft_offload"`, `"splice"`, `"prewarmed_splice"`,
    /// `"userspace"`, `"auto"`). `None` on legacy `fabricd` builds that omit this field.
    #[serde(default)]
    pub dataplane_mode: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ListRoutesResponse {
    #[serde(default)]
    routes: Vec<ListedFabricRoute>,
}

/// Per-business physical traffic usage summary included in `GET /v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusinessUsageBreakdown {
    pub business_id: String,
    pub display_name: String,
    pub quota_share_pct: u8,
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
    pub billed_bytes: u64,
    pub active_routes: usize,
}

/// Full VPS-wide physical quota and per-business usage status returned by `GET /v1/status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeQuotaStatusResponse {
    pub node_id: String,
    pub billing_mode: CarrierBillingMode,
    pub monthly_quota_bytes: Option<u64>,
    pub soft_limit_pct: u8,
    pub hard_limit_pct: u8,
    pub soft_limit_bytes: Option<u64>,
    pub hard_limit_bytes: Option<u64>,
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
    pub raw_billed_bytes: u64,
    pub calibrated_offset_bytes: i64,
    pub effective_billed_bytes: u64,
    pub quota_used_ratio: Option<f64>,
    pub quota_elapsed_ratio: f64,
    pub soft_throttled: bool,
    pub hard_exhausted: bool,
    pub period_start_utc: String,
    pub period_end_utc: String,
    #[serde(default)]
    pub businesses: Vec<BusinessUsageBreakdown>,
}

/// Reported Linux kernel dataplane capabilities exposed via `GET /v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DataplaneCapabilityStatus {
    #[serde(default)]
    pub splice_zero_copy: bool,
    #[serde(default)]
    pub kernel_wireguard: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_wireguard_detail: Option<String>,
    #[serde(default)]
    pub udp_gso: bool,
    #[serde(default)]
    pub udp_gro: bool,
    #[serde(default)]
    pub udp_reuseport: bool,
    #[serde(default)]
    pub udp_batch_mmsg: bool,
    #[serde(default)]
    pub nftables: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nftables_detail: Option<String>,
}

/// Liveness and capability summary returned by `GET /v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub node_id: String,
    pub version: String,
    pub protocol: String,
    pub kernel_fastpath: bool,
    #[serde(default)]
    pub dataplane_name: String,
    #[serde(default)]
    pub capabilities: DataplaneCapabilityStatus,
    pub active_businesses: usize,
    pub active_routes: usize,
}

/// Structured JSON error body returned on 4xx/5xx responses from `fabricd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorResponse {
    pub code: String,
    #[serde(alias = "message", default)]
    pub error: String,
}

/// Generic result of deleting a named HarborFabric Phase 2 control-plane resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteResourceResponse {
    #[serde(alias = "id")]
    pub resource_id: String,
    pub removed: bool,
}

// ============================================================================
// Logical Ingress Endpoint Leases & Reachable Exits (`/v1/fabric/*`)
// ============================================================================

/// High-level, routing-opaque request to bind or update a stable logical ingress listener
/// (`POST /v1/fabric/endpoints`).
///
/// Deliberately excludes `pin_hops`, `eligible_links`, `operator_override`, and
/// `routing_mode` so application tenants cannot leak or override physical routing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindIngressEndpointRequest {
    pub endpoint_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    pub listen_addr: SocketAddr,
    #[serde(default)]
    pub protocol: L4Protocol,
    pub egress_node_id: String,
    pub service_tag: String,
    #[serde(default)]
    pub traffic_class: TrafficClass,
}

impl BindIngressEndpointRequest {
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_resource_id(&self.endpoint_id) {
            return Err(format!("invalid endpoint_id `{}`", self.endpoint_id));
        }
        if !is_valid_resource_id(&self.egress_node_id) {
            return Err(format!("invalid egress_node_id `{}`", self.egress_node_id));
        }
        if !is_valid_service_tag(&self.service_tag) {
            return Err(format!("invalid service_tag `{}`", self.service_tag));
        }
        if let Some(ref tid) = self.tenant_id
            && !tid.is_empty()
            && !is_valid_resource_id(tid)
        {
            return Err(format!("invalid tenant_id `{tid}`"));
        }
        Ok(())
    }
}

/// Live runtime status of a stable logical ingress endpoint (`POST/GET /v1/fabric/endpoints`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressEndpointStatus {
    pub endpoint_id: String,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub business_id: String,
    pub listen_addr: SocketAddr,
    #[serde(default)]
    pub protocol: L4Protocol,
    pub egress_node_id: String,
    pub service_tag: String,
    #[serde(default)]
    pub traffic_class: TrafficClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_manifest_id: Option<String>,
    #[serde(default)]
    pub active_hop_count: usize,
    #[serde(default)]
    pub healthy: bool,
    #[serde(default)]
    pub active_flows: u64,
    #[serde(default)]
    pub swaps_total: u64,
}

/// Logical exit reachability summary returned by `GET /v1/fabric/exits` WITHOUT exposing
/// intermediate physical hops or carrier addresses.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReachableExitSummary {
    pub node_id: String,
    #[serde(default)]
    pub service_tags: Vec<String>,
    #[serde(default)]
    pub healthy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_rtt_ms: Option<f64>,
}

/// Collection of reachable logical exit nodes (`GET /v1/fabric/exits`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ListReachableExitsResponse {
    #[serde(default)]
    pub exits: Vec<ReachableExitSummary>,
}

// ============================================================================
// Phase 2: Kernel WireGuard Backbone v1 DTOs (`/v1/wg/interfaces`)
// ============================================================================

/// Declarative kernel WireGuard interface upsert request (`PUT /v1/wg/interfaces/{id}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertWgInterfaceRequest {
    pub business_id: String,
    /// Linux WireGuard interface name (e.g. `"mh-kwg0"`, <= 15 ASCII bytes).
    pub ifname: String,
    /// Path to a host `0600` private-key file (raw keys are NEVER returned in responses).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_file: Option<String>,
    /// Interface IP addresses in CIDR form (e.g. `["100.126.0.7/32"]`).
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fwmark: Option<u32>,
    /// Optimistic concurrency generation (conflict check enforced when > 0).
    #[serde(default)]
    pub generation: u64,
    /// When `true`, `fabricd` installs `rtnetlink` host/prefix routes for peer `allowed_ips`.
    #[serde(default)]
    pub install_routes: bool,
    /// Optional preferred source IPv4/IPv6 (`RTA_PREFSRC`) stamped onto installed routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_src: Option<String>,
    /// When `true`, `fabricd` enables per-interface IPv4 L3 forwarding
    /// (`net.ipv4.conf.<ifname>.forwarding=1`) so intermediate hops forward
    /// multi-hop kernel WireGuard packets in-kernel.
    #[serde(default)]
    pub l3_forward: bool,
}

/// Declarative WireGuard peer upsert request (`PUT /v1/wg/interfaces/{id}/peers/{peer_id}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertWgPeerRequest {
    pub business_id: String,
    /// Base64-encoded WireGuard Curve25519 public key.
    pub public_key: String,
    /// Optional path to a host `0600` preshared-key file (NEVER returned in any response DTO).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key_file: Option<String>,
    /// Optional peer UDP endpoint (`ip:port` or `host:port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Allowed routed CIDRs for this peer (e.g. `["100.126.0.8/32"]`).
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_secs: Option<u16>,
    /// Optional caller-declared reachability link policy governing this peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eligible_link: Option<EligibleLink>,
    /// Optional logical destination carrier node ID for Carrier FIB authorization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_node_id: Option<String>,
    /// When `true`, explicitly bypasses carrier-aware routing graph enforcement for this peer.
    #[serde(default, skip_serializing_if = "is_false")]
    pub operator_override: bool,
}

/// Sanitized WireGuard peer runtime statistics view (NEVER includes keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgPeerStatsView {
    pub peer_id: String,
    pub public_key: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub last_handshake_unix: Option<u64>,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub keepalive_secs: Option<u16>,
}

/// Sanitized kernel WireGuard interface status and peer telemetry view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgInterfaceStatusResponse {
    pub interface_id: String,
    pub business_id: String,
    pub ifname: String,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub desired_generation: u64,
    #[serde(default)]
    pub observed_generation: u64,
    /// Reconciliation condition (`"ready" | "reconciling" | "degraded" | "hard_stopped" | "simulated"`).
    pub condition: String,
    #[serde(default)]
    pub last_error: Option<String>,
    /// Number of L3 `rtnetlink` peer routes currently installed for this interface.
    #[serde(default)]
    pub routes_installed: usize,
    /// Whether the kernel WG interface is currently hard-stopped by carrier quota enforcement.
    #[serde(default)]
    pub hard_stopped: bool,
    #[serde(default)]
    pub peers: Vec<WgPeerStatsView>,
}

// ============================================================================
// Wire-exact HarborFabric `v1` Authenticated Split-TCP Trunk DTOs (§3.9)
// ============================================================================

/// Payload protection mode requested on local trunk API endpoints (§2.1, §3.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum TrunkProtectionMode {
    /// Mutually authenticated endpoint TLS 1.3 with intermediate ciphertext splicing.
    #[default]
    #[serde(rename = "e2e_tls13")]
    E2eTls13,
    /// Caller provides independent end-to-end authenticated encryption and channel binding `C`.
    #[serde(rename = "passthrough_splice")]
    PassthroughSplice,
}

/// Wire DTO for endpoint TLS 1.3 cipher preference / selection (§3.7, §3.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum TrunkCipherDto {
    /// Let `fabricd` choose from measured profiles and §3.7 capability seeds.
    #[default]
    #[serde(rename = "auto")]
    Auto,
    /// AES-128-GCM (`"aes_128_gcm"`).
    #[serde(rename = "aes_128_gcm")]
    Aes128Gcm,
    /// ChaCha20-Poly1305 (`"chacha20_poly1305"`).
    #[serde(rename = "chacha20_poly1305")]
    ChaCha20Poly1305,
}

/// Frozen machine-readable error classifications for `/v1/trunk/*` endpoints (§3.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrunkErrorCode {
    /// Trunk transport is unavailable; caller may consider independently authorized legacy transport.
    TrunkUnavailable,
    /// Requested capability/cipher/mode is unsupported; select a compatible protected transport.
    UnsupportedCapability,
    /// Carrier routing/policy denied the request; hard deny (no silent bypass).
    CarrierPolicyRejected,
    /// Authorization or containment was revoked; hard deny and cancel immediately.
    AuthorizationRevoked,
    /// Duplicate or replayed flow/bundle lane identity; hard deny.
    ReplayRejected,
    /// Relevant carrier quota accounting domain exhausted; hard deny.
    QuotaExhausted,
    /// Route, FIB, manifest, or service-mapping generation is stale; refresh and reauthorize.
    StaleGeneration,
    /// Requested terminal service tag is absent or unavailable.
    ServiceUnavailable,
    /// Failure occurred after application bytes may have been delivered; application recovery required.
    DeliveryUncertain,
}

impl TrunkErrorCode {
    /// Returns the exact wire `snake_case` code string matching `ApiErrorResponse.code`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TrunkUnavailable => "trunk_unavailable",
            Self::UnsupportedCapability => "unsupported_capability",
            Self::CarrierPolicyRejected => "carrier_policy_rejected",
            Self::AuthorizationRevoked => "authorization_revoked",
            Self::ReplayRejected => "replay_rejected",
            Self::QuotaExhausted => "quota_exhausted",
            Self::StaleGeneration => "stale_generation",
            Self::ServiceUnavailable => "service_unavailable",
            Self::DeliveryUncertain => "delivery_uncertain",
        }
    }

    /// Parses an `ApiErrorResponse.code` string into a typed [`TrunkErrorCode`].
    pub fn from_api_code(code: &str) -> Option<Self> {
        match code {
            "trunk_unavailable" => Some(Self::TrunkUnavailable),
            "unsupported_capability" => Some(Self::UnsupportedCapability),
            "carrier_policy_rejected" => Some(Self::CarrierPolicyRejected),
            "authorization_revoked" => Some(Self::AuthorizationRevoked),
            "replay_rejected" => Some(Self::ReplayRejected),
            "quota_exhausted" => Some(Self::QuotaExhausted),
            "stale_generation" => Some(Self::StaleGeneration),
            "service_unavailable" => Some(Self::ServiceUnavailable),
            "delivery_uncertain" => Some(Self::DeliveryUncertain),
            _ => None,
        }
    }

    /// Returns `true` for security/policy/quota hard denials that MUST NOT be transformed into
    /// ordinary transport fallbacks (§3.9, §4.6).
    pub const fn is_hard_deny(self) -> bool {
        matches!(
            self,
            Self::CarrierPolicyRejected
                | Self::AuthorizationRevoked
                | Self::ReplayRejected
                | Self::QuotaExhausted
        )
    }

    /// Returns `true` when the caller may consider an independently authorized alternate transport.
    pub const fn allows_authorized_fallback(self) -> bool {
        matches!(
            self,
            Self::TrunkUnavailable | Self::UnsupportedCapability | Self::ServiceUnavailable
        )
    }
}

/// Terminal-local target backing a registered trunk service (§3.9).
///
/// Strictly restricts targets to local loopback TCP (`127.0.0.1:<port>` / `[::1]:<port>`),
/// an absolute local Unix Domain Socket path, or caller-pulled `POST /v1/trunk/accept`.
/// Arbitrary remote `host:port` destinations are structurally unrepresentable and forbidden.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TrunkLocalTarget {
    /// Approved loopback TCP endpoint on the terminal host (`ip.is_loopback() && port > 0`).
    LoopbackTcp { addr: SocketAddr },
    /// Approved local Unix Domain Socket path (absolute, no `..`, no NUL).
    UnixSocket { path: String },
    /// Incoming flows are claimed directly by the terminal business via `POST /v1/trunk/accept`.
    AcceptPull,
}

impl TrunkLocalTarget {
    /// Validates that this local service target satisfies strict terminal-local safety rules.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::LoopbackTcp { addr } => {
                let ip = match addr.ip() {
                    std::net::IpAddr::V6(v6) => v6
                        .to_ipv4_mapped()
                        .map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4),
                    v4 => v4,
                };
                if !ip.is_loopback() {
                    return Err(format!(
                        "trunk service local_target `{addr}` must be a loopback address (127.0.0.0/8 or ::1)"
                    ));
                }
                if addr.port() == 0 {
                    return Err("trunk service loopback TCP port must be non-zero".to_owned());
                }
                Ok(())
            }
            Self::UnixSocket { path } => {
                if !path.starts_with('/')
                    || path.len() < 2
                    || path.len() > MAX_UNIX_SOCKET_PATH_LEN
                    || path.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
                    || path.split('/').any(|seg| seg == "..")
                {
                    return Err(format!(
                        "trunk service unix_socket path `{path}` must be a clean absolute socket path"
                    ));
                }
                Ok(())
            }
            Self::AcceptPull => Ok(()),
        }
    }
}

/// Hardware/kernel capability report advertised inside [`TrunkCapabilityResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TrunkCapability {
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub kernel_release: String,
    #[serde(default)]
    pub cpu_model: String,
    #[serde(default)]
    pub aes: bool,
    #[serde(default)]
    pub vaes: bool,
    #[serde(default)]
    pub avx512f: bool,
    #[serde(default)]
    pub sha_ni: bool,
    #[serde(default)]
    pub tx_checksum: bool,
    #[serde(default)]
    pub ktls_aes_tx_rx: bool,
    #[serde(default)]
    pub ktls_chacha_tx_rx: bool,
    #[serde(default)]
    pub ktls_rekey: bool,
    #[serde(default)]
    pub metered_ktls_qualified: bool,
    #[serde(default)]
    pub capability_generation: u64,
}

/// Response returned by `GET /v1/trunk/capabilities` (§3.7, §3.9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrunkCapabilityResponse {
    pub trunk_enabled: bool,
    pub allow_transit: bool,
    pub allow_passthrough: bool,
    pub enable_ktls: bool,
    pub enable_metered_ktls: bool,
    pub trunk_port: u16,
    pub data_attach_endpoint: String,
    pub max_lanes: u8,
    pub max_hops: usize,
    pub snapshot_generation: u64,
    pub snapshot_complete: bool,
    pub local: TrunkCapability,
    #[serde(default)]
    pub supported_modes: Vec<TrunkProtectionMode>,
    #[serde(default)]
    pub supported_ciphers: Vec<TrunkCipherDto>,
}

const fn default_trunk_service_max_lanes() -> u8 {
    MAX_TRUNK_LANES
}

const fn default_trunk_service_ttl_secs() -> u64 {
    60
}

const fn default_trunk_one_lane() -> u8 {
    1
}

const fn default_trunk_accept_wait_ms() -> u64 {
    30_000
}

/// Request sent to `POST /v1/trunk/services/register` (§3.9).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterTrunkServiceRequest {
    pub business_id: String,
    #[serde(default)]
    pub tenant_id: String,
    pub service_tag: String,
    pub local_target: TrunkLocalTarget,
    #[serde(default)]
    pub permitted_modes: Vec<TrunkProtectionMode>,
    #[serde(default = "default_trunk_service_max_lanes")]
    pub max_lanes: u8,
    #[serde(default)]
    pub one_shot: bool,
    #[serde(default = "default_trunk_service_ttl_secs")]
    pub ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_ref: Option<String>,
}

impl fmt::Debug for RegisterTrunkServiceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterTrunkServiceRequest")
            .field("business_id", &self.business_id)
            .field("tenant_id", &self.tenant_id)
            .field("service_tag", &self.service_tag)
            .field("local_target", &self.local_target)
            .field("permitted_modes", &self.permitted_modes)
            .field("max_lanes", &self.max_lanes)
            .field("one_shot", &self.one_shot)
            .field("ttl_secs", &self.ttl_secs)
            .field(
                "authorization_ref",
                &self.authorization_ref.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl RegisterTrunkServiceRequest {
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_resource_id(&self.business_id) {
            return Err(format!("invalid business_id `{}`", self.business_id));
        }
        if !is_valid_service_tag(&self.service_tag) {
            return Err(format!("invalid service_tag `{}`", self.service_tag));
        }
        self.local_target.validate()?;
        if self.max_lanes == 0 || self.max_lanes > MAX_TRUNK_LANES {
            return Err(format!(
                "max_lanes {} outside 1..={MAX_TRUNK_LANES}",
                self.max_lanes
            ));
        }
        if self.ttl_secs == 0 {
            return Err("ttl_secs must be non-zero".to_owned());
        }
        Ok(())
    }
}

/// Response returned by `POST /v1/trunk/services/register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterTrunkServiceResponse {
    pub service_id: String,
    pub service_tag: String,
    pub service_mapping_generation: u64,
    pub one_shot: bool,
    pub ttl_secs: u64,
    pub expires_at_ms: u64,
}

/// Lease renewal request sent to `POST /v1/trunk/services/heartbeat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrunkServiceHeartbeatRequest {
    pub business_id: String,
    pub service_id: String,
    pub service_tag: String,
    #[serde(default)]
    pub service_mapping_generation: u64,
}

impl TrunkServiceHeartbeatRequest {
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_resource_id(&self.business_id) {
            return Err(format!("invalid business_id `{}`", self.business_id));
        }
        if !is_valid_resource_id(&self.service_id) {
            return Err(format!("invalid service_id `{}`", self.service_id));
        }
        if !is_valid_service_tag(&self.service_tag) {
            return Err(format!("invalid service_tag `{}`", self.service_tag));
        }
        Ok(())
    }
}

/// Response returned by `POST /v1/trunk/services/heartbeat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrunkServiceHeartbeatResponse {
    pub service_id: String,
    pub service_tag: String,
    pub service_mapping_generation: u64,
    pub ttl_secs: u64,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub active_flows: u32,
}

/// Path & cipher planning query sent to `POST /v1/trunk/plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanTrunkRequest {
    pub business_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    pub dst_node_id: String,
    pub service_tag: String,
    #[serde(default)]
    pub mode: TrunkProtectionMode,
    #[serde(default)]
    pub preferred_cipher: TrunkCipherDto,
    #[serde(default)]
    pub traffic_class: TrafficClass,
    #[serde(default = "default_trunk_one_lane")]
    pub requested_lanes: u8,
    #[serde(default)]
    pub allow_backup_only: bool,
}

impl PlanTrunkRequest {
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_resource_id(&self.business_id) {
            return Err(format!("invalid business_id `{}`", self.business_id));
        }
        if !is_valid_resource_id(&self.dst_node_id) {
            return Err(format!("invalid dst_node_id `{}`", self.dst_node_id));
        }
        if !is_valid_service_tag(&self.service_tag) {
            return Err(format!("invalid service_tag `{}`", self.service_tag));
        }
        if self.requested_lanes == 0 || self.requested_lanes > MAX_TRUNK_LANES {
            return Err(format!(
                "requested_lanes {} outside 1..={MAX_TRUNK_LANES}",
                self.requested_lanes
            ));
        }
        Ok(())
    }
}

/// Single authorized candidate trunk path returned inside [`PlanTrunkResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrunkPlannedPath {
    pub manifest_id: String,
    pub manifest_hash_hex: String,
    pub effective_chain: Vec<String>,
    pub hop_count: usize,
    pub recommended_cipher: TrunkCipherDto,
    pub recommended_lanes: u8,
    pub max_lanes: u8,
    pub est_rtt_ms: f64,
    pub backup_only: bool,
    pub route_generation: u64,
    pub graph_epoch: u64,
    pub expires_at_ms: u64,
}

/// Response returned by `POST /v1/trunk/plan`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanTrunkResponse {
    pub eligible: bool,
    pub dst_node_id: String,
    pub service_tag: String,
    pub mode: TrunkProtectionMode,
    pub selected: Option<TrunkPlannedPath>,
    #[serde(default)]
    pub alternates: Vec<TrunkPlannedPath>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<TrunkErrorCode>,
    #[serde(default)]
    pub reason: String,
}

/// Request sent to `POST /v1/trunk/dial` (§3.9).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialTrunkRequest {
    pub business_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    pub dst_node_id: String,
    pub service_tag: String,
    #[serde(default)]
    pub mode: TrunkProtectionMode,
    #[serde(default)]
    pub cipher: TrunkCipherDto,
    #[serde(default)]
    pub traffic_class: TrafficClass,
    /// 128-bit bundle ID shared across all parallel lanes in one transfer bundle.
    pub bundle_id: String,
    /// Zero-based lane index (`0 <= lane_index < lane_count <= MAX_TRUNK_LANES`).
    #[serde(default)]
    pub lane_index: u8,
    /// Total immutable lane count for this bundle (`1..=MAX_TRUNK_LANES`).
    #[serde(default = "default_trunk_one_lane")]
    pub lane_count: u8,
    /// Session-scoped business authorization reference (redacted in `Debug`).
    pub authorization_ref: String,
    /// Optional explicit manifest hash selected via `POST /v1/trunk/plan`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_hash_hex: Option<String>,
    /// Optional explicit opt-in for backup-only carrier paths.
    #[serde(default)]
    pub allow_backup_only: bool,
    /// Optional bounded transfer-epoch byte cap (`<= 16 GiB`) qualifying the lane for Linux `kTLS` offload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounded_transfer_bytes: Option<u64>,
}

impl fmt::Debug for DialTrunkRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DialTrunkRequest")
            .field("business_id", &self.business_id)
            .field("tenant_id", &self.tenant_id)
            .field("dst_node_id", &self.dst_node_id)
            .field("service_tag", &self.service_tag)
            .field("mode", &self.mode)
            .field("cipher", &self.cipher)
            .field("traffic_class", &self.traffic_class)
            .field("bundle_id", &self.bundle_id)
            .field("lane_index", &self.lane_index)
            .field("lane_count", &self.lane_count)
            .field("authorization_ref", &"[REDACTED]")
            .field("manifest_hash_hex", &self.manifest_hash_hex)
            .field("allow_backup_only", &self.allow_backup_only)
            .field("bounded_transfer_bytes", &self.bounded_transfer_bytes)
            .finish()
    }
}

impl DialTrunkRequest {
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_resource_id(&self.business_id) {
            return Err(format!("invalid business_id `{}`", self.business_id));
        }
        if !is_valid_resource_id(&self.dst_node_id) {
            return Err(format!("invalid dst_node_id `{}`", self.dst_node_id));
        }
        if !is_valid_service_tag(&self.service_tag) {
            return Err(format!("invalid service_tag `{}`", self.service_tag));
        }
        if self.bundle_id.trim().is_empty() {
            return Err("bundle_id must not be empty".to_owned());
        }
        if self.lane_count == 0
            || self.lane_count > MAX_TRUNK_LANES
            || self.lane_index >= self.lane_count
        {
            return Err(format!(
                "invalid lane bounds: lane_index={} lane_count={} (max={MAX_TRUNK_LANES})",
                self.lane_index, self.lane_count
            ));
        }
        if self.authorization_ref.trim().is_empty() {
            return Err("authorization_ref must not be empty".to_owned());
        }
        if let Some(ref mh) = self.manifest_hash_hex
            && !is_valid_hex_256(mh)
        {
            return Err(format!("invalid manifest_hash_hex `{mh}`"));
        }
        Ok(())
    }
}

/// Response returned by `POST /v1/trunk/dial` (§3.9).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialTrunkResponse {
    pub flow_id: String,
    pub attach_endpoint: String,
    /// Single-use local attachment ticket presented on `trunk-data.sock` (redacted in `Debug`).
    pub attach_ticket: String,
    pub route_generation: u64,
    pub effective_chain: Vec<String>,
    pub mode: TrunkProtectionMode,
    pub cipher: TrunkCipherDto,
    /// Lowercase hex-encoded 32-byte endpoint channel binding `C = SHA256(immutable_signed_request || terminal_ROUTED)`.
    #[serde(default)]
    pub channel_binding_hex: String,
    pub attach_timeout_ms: u64,
}

impl fmt::Debug for DialTrunkResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DialTrunkResponse")
            .field("flow_id", &self.flow_id)
            .field("attach_endpoint", &self.attach_endpoint)
            .field("attach_ticket", &"[REDACTED]")
            .field("route_generation", &self.route_generation)
            .field("effective_chain", &self.effective_chain)
            .field("mode", &self.mode)
            .field("cipher", &self.cipher)
            .field("channel_binding_hex", &self.channel_binding_hex)
            .field("attach_timeout_ms", &self.attach_timeout_ms)
            .finish()
    }
}

/// Request sent to `POST /v1/trunk/accept` by a terminal business claiming an incoming trunk flow (§3.9).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptTrunkRequest {
    pub business_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    pub service_id: String,
    pub service_tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_id: Option<String>,
    #[serde(default = "default_trunk_accept_wait_ms")]
    pub wait_timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_ref: Option<String>,
}

impl fmt::Debug for AcceptTrunkRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptTrunkRequest")
            .field("business_id", &self.business_id)
            .field("tenant_id", &self.tenant_id)
            .field("service_id", &self.service_id)
            .field("service_tag", &self.service_tag)
            .field("flow_id", &self.flow_id)
            .field("wait_timeout_ms", &self.wait_timeout_ms)
            .field(
                "authorization_ref",
                &self.authorization_ref.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl AcceptTrunkRequest {
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_resource_id(&self.business_id) {
            return Err(format!("invalid business_id `{}`", self.business_id));
        }
        if !is_valid_resource_id(&self.service_id) {
            return Err(format!("invalid service_id `{}`", self.service_id));
        }
        if !is_valid_service_tag(&self.service_tag) {
            return Err(format!("invalid service_tag `{}`", self.service_tag));
        }
        if let Some(ref fid) = self.flow_id
            && !is_valid_resource_id(fid)
        {
            return Err(format!("invalid flow_id `{fid}`"));
        }
        Ok(())
    }
}

/// Response returned by `POST /v1/trunk/accept` with the local attachment ticket and channel binding `C`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptTrunkResponse {
    pub flow_id: String,
    pub bundle_id: String,
    pub lane_index: u8,
    pub lane_count: u8,
    pub origin_node_id: String,
    pub service_tag: String,
    pub mode: TrunkProtectionMode,
    pub cipher: TrunkCipherDto,
    pub channel_binding_hex: String,
    pub attach_endpoint: String,
    pub attach_ticket: String,
    pub attach_timeout_ms: u64,
    pub route_generation: u64,
}

impl fmt::Debug for AcceptTrunkResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptTrunkResponse")
            .field("flow_id", &self.flow_id)
            .field("bundle_id", &self.bundle_id)
            .field("lane_index", &self.lane_index)
            .field("lane_count", &self.lane_count)
            .field("origin_node_id", &self.origin_node_id)
            .field("service_tag", &self.service_tag)
            .field("mode", &self.mode)
            .field("cipher", &self.cipher)
            .field("channel_binding_hex", &self.channel_binding_hex)
            .field("attach_endpoint", &self.attach_endpoint)
            .field("attach_ticket", &"[REDACTED]")
            .field("attach_timeout_ms", &self.attach_timeout_ms)
            .field("route_generation", &self.route_generation)
            .finish()
    }
}

/// Sanitized registered trunk service summary inside [`TrunkStatusResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrunkServiceSummary {
    pub service_id: String,
    pub business_id: String,
    pub service_tag: String,
    pub service_mapping_generation: u64,
    pub one_shot: bool,
    pub active_flows: u32,
    pub expires_at_ms: u64,
}

/// Sanitized active trunk flow telemetry inside [`TrunkStatusResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrunkFlowSummary {
    pub flow_id: String,
    pub bundle_id: String,
    pub business_id: String,
    pub service_tag: String,
    pub role: String,
    pub mode: TrunkProtectionMode,
    pub cipher: TrunkCipherDto,
    pub effective_chain: Vec<String>,
    pub lane_index: u8,
    pub lane_count: u8,
    pub route_generation: u64,
    pub ktls_active: bool,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

/// Live trunk subsystem status snapshot returned by `GET /v1/trunk/status` (§3.9).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TrunkStatusResponse {
    pub node_id: String,
    pub trunk_enabled: bool,
    pub allow_transit: bool,
    pub allow_passthrough: bool,
    pub trunk_port: u16,
    #[serde(default)]
    pub listen_addrs: Vec<String>,
    pub snapshot_generation: u64,
    pub snapshot_complete: bool,
    pub active_origin_flows: u32,
    pub active_transit_flows: u32,
    pub active_terminal_flows: u32,
    pub pending_admissions: u32,
    pub replay_cache_entries: u64,
    pub admissions_accepted_total: u64,
    pub admissions_rejected_total: u64,
    #[serde(default)]
    pub services: Vec<TrunkServiceSummary>,
    #[serde(default)]
    pub flows: Vec<TrunkFlowSummary>,
}

// ============================================================================
// Client configuration, policy container, and error types
// ============================================================================

/// Caller-owned L4 reachability policy sent to `fabricd` during business registration.
///
/// Contains strictly L4 targets, peer node IDs, and eligible reachability links — never VPN
/// user credentials, grants, or Mihomo policy rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FabricBusinessPolicy {
    pub allowed_targets: Vec<String>,
    pub allowed_peers: Vec<String>,
    pub eligible_links: Vec<EligibleLink>,
    pub default_traffic_class: TrafficClass,
    pub quota_share_pct: u8,
}

impl Default for FabricBusinessPolicy {
    fn default() -> Self {
        Self {
            allowed_targets: Vec::new(),
            allowed_peers: Vec::new(),
            eligible_links: Vec::new(),
            default_traffic_class: TrafficClass::Interactive,
            quota_share_pct: default_quota_share_pct(),
        }
    }
}

/// Runtime configuration for connecting to a local `fabricd` Unix Domain Socket.
#[derive(Clone, PartialEq, Eq)]
pub struct FabricClientConfig {
    pub socket_path: PathBuf,
    pub disabled: bool,
    pub auth_token: Option<String>,
    pub business_id: String,
    pub display_name: String,
    pub io_timeout: Duration,
    /// Optional explicit heartbeat interval override (primarily for tests; when `None`,
    /// uses `max(1s, ttl_secs / 3)` per HarborFabric lease contract).
    pub heartbeat_interval_override: Option<Duration>,
}

impl fmt::Debug for FabricClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FabricClientConfig")
            .field("socket_path", &self.socket_path)
            .field("disabled", &self.disabled)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("business_id", &self.business_id)
            .field("display_name", &self.display_name)
            .field("io_timeout", &self.io_timeout)
            .field(
                "heartbeat_interval_override",
                &self.heartbeat_interval_override,
            )
            .finish()
    }
}

impl Default for FabricClientConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            disabled: false,
            auth_token: None,
            business_id: DEFAULT_BUSINESS_ID.to_owned(),
            display_name: DEFAULT_DISPLAY_NAME.to_owned(),
            io_timeout: DEFAULT_IO_TIMEOUT,
            heartbeat_interval_override: None,
        }
    }
}

impl FabricClientConfig {
    /// Construct a configuration pointing at an explicit Unix Domain Socket path.
    pub fn for_socket(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            ..Self::default()
        }
    }

    /// Resolve configuration from process environment variables:
    /// - `MESHHARBOR_FABRIC_DISABLED`
    /// - `MESHHARBOR_FABRIC_SOCKET`
    /// - `MESHHARBOR_FABRIC_TOKEN`
    pub fn from_env() -> Self {
        Self::from_env_lookup(|k| std::env::var(k).ok())
    }

    /// Pure environment-variable resolver (testable without mutating process environment).
    pub fn from_env_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let disabled = lookup(ENV_FABRIC_DISABLED)
            .as_deref()
            .is_some_and(parse_env_truthy);
        let socket_path = lookup(ENV_FABRIC_SOCKET)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH));
        let auth_token = lookup(ENV_FABRIC_TOKEN)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        Self {
            socket_path,
            disabled,
            auth_token,
            ..Self::default()
        }
    }
}

fn parse_env_truthy(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Compute lease heartbeat period (`ttl_secs / 3`, floored to 1 second).
pub fn heartbeat_interval_for_ttl(ttl_secs: u64) -> Duration {
    Duration::from_secs((ttl_secs / 3).max(1))
}

/// Callback invoked whenever `GET /v1/status` returns a fresh VPS-wide quota snapshot.
pub type QuotaSyncHook = Arc<dyn Fn(&NodeQuotaStatusResponse) + Send + Sync>;

/// Errors returned by [`FabricClientHandle`] control-plane RPCs.
#[derive(Debug, Error)]
pub enum FabricClientError {
    #[error("HarborFabric Unix control plane is not supported on this platform")]
    UnsupportedPlatform,
    #[error("invalid route identifier `{0}`")]
    InvalidRouteId(String),
    #[error("invalid HTTP request parameter: {0}")]
    InvalidRequest(String),
    #[error("fabricd request timed out after {0:?}")]
    Timeout(Duration),
    #[error("transport i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP framing error: {0}")]
    Http(String),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("fabricd returned HTTP {status} ({code}): {message}")]
    Api {
        status: u16,
        code: String,
        message: String,
    },
}

impl FabricClientError {
    pub fn is_business_not_found(&self) -> bool {
        matches!(self, Self::Api { status: 404, code, .. } if code == "business_not_found")
    }

    pub fn is_invalid_lease(&self) -> bool {
        matches!(self, Self::Api { status: 401, code, .. } if code == "invalid_lease")
    }

    pub fn needs_re_register(&self) -> bool {
        self.is_business_not_found() || self.is_invalid_lease()
    }

    /// Trunk endpoints also use authorization_revoked for an expired business.
    /// Match the complete fabricd message for our business. A device, token or
    /// policy revocation must never trigger recovery or an authorized fallback.
    pub(crate) fn needs_trunk_re_register(&self, business_id: &str) -> bool {
        let Self::Api {
            status,
            code,
            message,
        } = self
        else {
            return false;
        };
        match (*status, code.as_str()) {
            (401, "invalid_lease") => true,
            (404, "business_not_found") | (401, "authorization_revoked") => {
                message == &format!("business `{business_id}` is not registered")
                    || (*status == 401
                        && message == &format!("business `{business_id}` lease has expired"))
            }
            _ => false,
        }
    }

    pub fn is_generation_conflict(&self) -> bool {
        matches!(self, Self::Api { status: 409, code, .. } if code == "generation_conflict")
    }

    /// Parses a typed [`TrunkErrorCode`] if `fabricd` returned a structured `/v1/trunk/*` error.
    pub fn trunk_error_code(&self) -> Option<TrunkErrorCode> {
        match self {
            Self::Api { code, .. } => TrunkErrorCode::from_api_code(code),
            _ => None,
        }
    }

    /// Returns `true` if this error is a hard security/policy/quota denial from `fabric-trunk`.
    pub fn is_trunk_hard_deny(&self) -> bool {
        self.trunk_error_code()
            .is_some_and(TrunkErrorCode::is_hard_deny)
    }

    /// Returns `true` if this error authorizes falling back from Bulk V3 to V2/V1/SFTP.
    pub fn allows_trunk_authorized_fallback(&self) -> bool {
        if self.is_trunk_hard_deny() {
            return false;
        }
        match self {
            Self::UnsupportedPlatform => true,
            Self::Api { status: 404 | 405 | 501, .. } => true,
            Self::Api { .. } => self
                .trunk_error_code()
                .is_some_and(TrunkErrorCode::allows_authorized_fallback),
            Self::Io(_) | Self::Timeout(_) => true,
            _ => false,
        }
    }
}

// ============================================================================
// Unix HTTP/1.1 over UDS transport & live client implementation
// ============================================================================

#[cfg(unix)]
mod unix_impl {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
    use std::io::ErrorKind;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    use serde::de::DeserializeOwned;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::UnixStream;
    use tokio::sync::{Mutex, RwLock, watch};
    use tokio::task::JoinHandle;

    /// Minimum interval between data-plane triggered background lease/route recovery runs.
    const RECOVERY_COOLDOWN: Duration = Duration::from_secs(2);
    /// Overall wall-clock deadline cap for a single `reconcile_routes` pass so a slow/hung
    /// `fabricd` with many routes can never stall callers for minutes.
    const RECONCILE_OVERALL_DEADLINE: Duration = Duration::from_secs(10);
    /// Overall wall-clock deadline cap for best-effort route teardown during `shutdown()`.
    const SHUTDOWN_TEARDOWN_DEADLINE: Duration = Duration::from_secs(5);

    fn canonical_socket_addr(sa: SocketAddr) -> SocketAddr {
        match sa.ip() {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(|v4| SocketAddr::new(IpAddr::V4(v4), sa.port()))
                .unwrap_or(sa),
            IpAddr::V4(_) => sa,
        }
    }

    /// Compare functional L4 forwarding attributes of two route specs while ignoring `generation`
    /// so unrelated auth-table revisions do not churn live `fabricd` `splice(2)` listeners.
    fn route_spec_matches(a: &RegisterRouteRequest, b: &RegisterRouteRequest) -> bool {
        a.business_id == b.business_id
            && a.route_id == b.route_id
            && a.protocol == b.protocol
            && a.source_node_id == b.source_node_id
            && a.target_node_id == b.target_node_id
            && a.target_addr == b.target_addr
            && a.traffic_class == b.traffic_class
            && a.link_direction == b.link_direction
            && a.stream_direction == b.stream_direction
            && a.network_scope == b.network_scope
            && a.pin_hops == b.pin_hops
            && a.eligible_links == b.eligible_links
            && a.bind_local == b.bind_local
            && a.pool_id == b.pool_id
            && a.tunnel_id == b.tunnel_id
            && a.source_allowlist == b.source_allowlist
            && a.dataplane_mode == b.dataplane_mode
            && a.udp_workers == b.udp_workers
            && a.egress_if == b.egress_if
            && a.operator_override == b.operator_override
            && a.routing_mode == b.routing_mode
    }

    fn canonical_target_key(target_addr: &str) -> String {
        let trimmed = target_addr.trim();
        if let Ok(sa) = trimmed.parse::<SocketAddr>() {
            canonical_socket_addr(sa).to_string()
        } else {
            trimmed.to_owned()
        }
    }

    #[derive(Debug, Default)]
    struct LiveRouteTable {
        by_id: HashMap<String, ActiveFabricRoute>,
        tcp_by_target: HashMap<SocketAddr, Vec<String>>,
        udp_by_target: HashMap<String, Vec<String>>,
        /// Monotonic generation bumped on every live-route upsert/invalidation/removal
        /// so supervisors can detect recovery transitions that occur between samples
        /// (`Codex R4 F7`).
        availability_gen: u64,
        udp_target_gen: HashMap<String, u64>,
    }

    impl LiveRouteTable {
        fn remove_from_target_index(&mut self, route_id: &str, route: &ActiveFabricRoute) {
            match route.protocol {
                L4Protocol::Tcp => {
                    if let Ok(sa) = route.target_addr.trim().parse::<SocketAddr>() {
                        let canon = canonical_socket_addr(sa);
                        if let Some(ids) = self.tcp_by_target.get_mut(&canon) {
                            ids.retain(|id| id != route_id);
                            if ids.is_empty() {
                                self.tcp_by_target.remove(&canon);
                            }
                        }
                    }
                }
                L4Protocol::Udp => {
                    let key = canonical_target_key(&route.target_addr);
                    if let Some(ids) = self.udp_by_target.get_mut(&key) {
                        ids.retain(|id| id != route_id);
                        if ids.is_empty() {
                            self.udp_by_target.remove(&key);
                            self.udp_target_gen.remove(&key);
                        }
                    }
                }
            }
        }

        fn upsert(&mut self, route: ActiveFabricRoute) -> u64 {
            if let Some(prev) = self.by_id.remove(&route.route_id) {
                self.remove_from_target_index(&prev.route_id, &prev);
            }
            self.availability_gen = self.availability_gen.wrapping_add(1).max(1);
            let avail_gen = self.availability_gen;
            match route.protocol {
                L4Protocol::Tcp => {
                    if let Ok(sa) = route.target_addr.trim().parse::<SocketAddr>() {
                        let canon = canonical_socket_addr(sa);
                        let ids = self.tcp_by_target.entry(canon).or_default();
                        if !ids.iter().any(|id| id == &route.route_id) {
                            ids.push(route.route_id.clone());
                            ids.sort();
                        }
                    }
                }
                L4Protocol::Udp => {
                    let key = canonical_target_key(&route.target_addr);
                    let ids = self.udp_by_target.entry(key.clone()).or_default();
                    if !ids.iter().any(|id| id == &route.route_id) {
                        ids.push(route.route_id.clone());
                        ids.sort();
                    }
                    self.udp_target_gen.insert(key, avail_gen);
                }
            }
            self.by_id.insert(route.route_id.clone(), route);
            avail_gen
        }

        fn remove(&mut self, route_id: &str) -> Option<ActiveFabricRoute> {
            let prev = self.by_id.remove(route_id)?;
            self.remove_from_target_index(route_id, &prev);
            self.availability_gen = self.availability_gen.wrapping_add(1).max(1);
            Some(prev)
        }

        fn invalidate_if_addr_matches(
            &mut self,
            route_id: &str,
            failed_addr: SocketAddr,
        ) -> bool {
            let matches = self
                .by_id
                .get(route_id)
                .is_some_and(|r| r.local_listen_addr == failed_addr);
            if matches {
                self.remove(route_id);
                true
            } else {
                false
            }
        }

        fn clear(&mut self) {
            self.by_id.clear();
            self.tcp_by_target.clear();
            self.udp_by_target.clear();
            self.udp_target_gen.clear();
            self.availability_gen = self.availability_gen.wrapping_add(1).max(1);
        }

        fn contains(&self, route_id: &str) -> bool {
            self.by_id.contains_key(route_id)
        }

        fn get(&self, route_id: &str) -> Option<ActiveFabricRoute> {
            self.by_id.get(route_id).cloned()
        }

        fn lookup_tcp_by_target(&self, target_addr: SocketAddr) -> Option<ActiveFabricRoute> {
            self.lookup_tcp_by_target_with_prefixes(target_addr, None)
        }

        fn lookup_tcp_by_target_with_prefixes(
            &self,
            target_addr: SocketAddr,
            allowed_prefixes: Option<&[&str]>,
        ) -> Option<ActiveFabricRoute> {
            let canon = canonical_socket_addr(target_addr);
            let ids = self.tcp_by_target.get(&canon)?;
            for id in ids {
                if let Some(prefixes) = allowed_prefixes
                    && !prefixes.iter().any(|p| id.starts_with(p))
                {
                    continue;
                }
                if let Some(route) = self.by_id.get(id) {
                    return Some(route.clone());
                }
            }
            None
        }

        fn lookup_udp_by_target(&self, target_addr: &str) -> Option<ActiveFabricRoute> {
            self.lookup_udp_by_target_with_prefixes(target_addr, None)
        }

        fn lookup_udp_by_target_with_prefixes(
            &self,
            target_addr: &str,
            allowed_prefixes: Option<&[&str]>,
        ) -> Option<ActiveFabricRoute> {
            let key = canonical_target_key(target_addr);
            let ids = self.udp_by_target.get(&key)?;
            for id in ids {
                if let Some(prefixes) = allowed_prefixes
                    && !prefixes.iter().any(|p| id.starts_with(p))
                {
                    continue;
                }
                if let Some(route) = self.by_id.get(id) {
                    return Some(route.clone());
                }
            }
            None
        }

        fn lookup_udp_availability_gen_with_prefixes(
            &self,
            target_addr: &str,
            allowed_prefixes: Option<&[&str]>,
        ) -> Option<u64> {
            self.lookup_udp_by_target_with_prefixes(target_addr, allowed_prefixes)?;
            let key = canonical_target_key(target_addr);
            Some(self.udp_target_gen.get(&key).copied().unwrap_or(1))
        }

        fn snapshot(&self) -> Vec<ActiveFabricRoute> {
            let mut out: Vec<ActiveFabricRoute> = self.by_id.values().cloned().collect();
            out.sort_by(|a, b| a.route_id.cmp(&b.route_id));
            out
        }
    }

    #[derive(Debug, Default)]
    struct RecoveryState {
        in_flight: bool,
        last_attempt: Option<Instant>,
    }

    #[derive(Debug, Clone)]
    struct HttpResponse {
        status_code: u16,
        body: Vec<u8>,
    }

    #[derive(Debug, Default)]
    struct PolicyState {
        policy: FabricBusinessPolicy,
        policy_gen: u64,
    }

    #[derive(Debug, Default)]
    struct LeaseState {
        lease_id: Option<String>,
        ttl_secs: u64,
        registered_policy_gen: u64,
    }

    pub(super) struct FabricClientInner {
        config: FabricClientConfig,
        health: HealthResponse,
        policy: RwLock<PolicyState>,
        /// Serializes business registration, route register/unregister/reconcile, heartbeat
        /// route replay, and shutdown route teardown so concurrent lifecycle operations never
        /// race, resurrect unregistered routes, or orphan routes after `shutdown()`.
        op_lock: Mutex<()>,
        lease: Mutex<LeaseState>,
        /// Current desired routes owned by this business (replayed after `fabricd` restart).
        tracked_routes: Mutex<HashMap<String, RegisterRouteRequest>>,
        /// Route IDs whose `DELETE` failed transiently; kept separate from `tracked_routes`
        /// so lease replay NEVER resurrects obsolete routes while still retrying cleanup.
        pub(super) pending_deletes: Mutex<HashSet<String>>,
        /// Hot-path thread-safe live route table (`route_id -> ActiveFabricRoute` +
        /// `target_addr -> route_id`) updated atomically on register, replay, unregister,
        /// lease loss, and shutdown. NEVER held across `.await`.
        live_routes: std::sync::RwLock<LiveRouteTable>,
        /// Last route specs explicitly confirmed by a successful `POST /v1/routes/register`
        /// (or replay). Used to gate `try_adopt_listed_live_route` because `GET /v1/routes`
        /// omits fields like `egress_if`: a failed spec replacement clears this entry so an
        /// older listener on `fabricd` is never falsely adopted as healthy. NEVER held across
        /// `.await`.
        confirmed_route_specs: std::sync::RwLock<HashMap<String, RegisterRouteRequest>>,
        hard_exhausted: AtomicBool,
        last_quota_status: std::sync::RwLock<Option<NodeQuotaStatusResponse>>,
        quota_sync_hook: std::sync::RwLock<Option<QuotaSyncHook>>,
        shutting_down: AtomicBool,
        cancel_tx: watch::Sender<bool>,
        /// Notifies subscribers (e.g., org-relay supervisor) whenever live route
        /// availability changes (registration, background recovery, invalidation,
        /// removal) so recovery between periodic samples is never missed (`Codex R4 F7`).
        route_event_tx: watch::Sender<u64>,
        heartbeat_task: std::sync::Mutex<Option<JoinHandle<()>>>,
        recovery_state: std::sync::Mutex<RecoveryState>,
    }

    fn validate_header_value(name: &str, value: &str) -> Result<(), FabricClientError> {
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(FabricClientError::InvalidRequest(format!(
                "control character in {name}"
            )));
        }
        Ok(())
    }

    async fn write_http_request<S: AsyncWrite + Unpin>(
        stream: &mut S,
        method: &str,
        path: &str,
        auth_token: Option<&str>,
        body: &[u8],
    ) -> Result<(), FabricClientError> {
        validate_header_value("method", method)?;
        validate_header_value("path", path)?;
        if let Some(tok) = auth_token {
            validate_header_value(HEADER_FABRIC_TOKEN, tok)?;
        }

        let mut out = Vec::with_capacity(256 + body.len());
        out.extend_from_slice(format!("{method} {path} HTTP/1.1\r\n").as_bytes());
        out.extend_from_slice(b"Host: localhost\r\n");
        out.extend_from_slice(b"Content-Type: application/json\r\n");
        if let Some(tok) = auth_token.filter(|s| !s.is_empty()) {
            out.extend_from_slice(format!("{HEADER_FABRIC_TOKEN}: {tok}\r\n").as_bytes());
        }
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        out.extend_from_slice(b"Connection: close\r\n\r\n");
        out.extend_from_slice(body);

        stream.write_all(&out).await?;
        stream.flush().await?;
        Ok(())
    }

    fn find_header_end(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n")
    }

    async fn read_head_block<S: AsyncRead + Unpin>(
        stream: &mut S,
    ) -> Result<(String, Vec<u8>), FabricClientError> {
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0_u8; 2048];
        loop {
            if let Some(pos) = find_header_end(&buf) {
                if pos + 4 > MAX_HEADER_BYTES {
                    return Err(FabricClientError::Http(format!(
                        "HTTP header section exceeds {MAX_HEADER_BYTES} bytes"
                    )));
                }
                let head = std::str::from_utf8(&buf[..pos])
                    .map_err(|e| FabricClientError::Http(format!("non-UTF-8 headers: {e}")))?
                    .to_owned();
                let leftover = buf[pos + 4..].to_vec();
                return Ok((head, leftover));
            }
            if buf.len() >= MAX_HEADER_BYTES {
                return Err(FabricClientError::Http(format!(
                    "HTTP header section exceeds {MAX_HEADER_BYTES} bytes"
                )));
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(FabricClientError::Http(
                    "connection closed before HTTP headers completed".into(),
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > MAX_HEADER_BYTES && find_header_end(&buf).is_none() {
                return Err(FabricClientError::Http(format!(
                    "HTTP header section exceeds {MAX_HEADER_BYTES} bytes"
                )));
            }
        }
    }

    fn parse_headers<'a>(
        lines: impl Iterator<Item = &'a str>,
    ) -> Result<HashMap<String, String>, FabricClientError> {
        let mut headers = HashMap::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let (k, v) = line.split_once(':').ok_or_else(|| {
                FabricClientError::Http(format!("malformed HTTP header line: {line}"))
            })?;
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "transfer-encoding" {
                return Err(FabricClientError::Http(
                    "Transfer-Encoding is not supported on HarborFabric control plane".into(),
                ));
            }
            if key == "content-length" && headers.contains_key("content-length") {
                return Err(FabricClientError::Http(
                    "duplicate Content-Length header".into(),
                ));
            }
            headers.insert(key, val);
        }
        Ok(headers)
    }

    async fn read_http_response<S: AsyncRead + Unpin>(
        stream: &mut S,
    ) -> Result<HttpResponse, FabricClientError> {
        let (head, leftover) = read_head_block(stream).await?;
        let mut lines = head.split("\r\n");
        let status_line = lines
            .next()
            .ok_or_else(|| FabricClientError::Http("missing HTTP status line".into()))?;
        let mut parts = status_line.splitn(3, ' ');
        let _version = parts
            .next()
            .ok_or_else(|| FabricClientError::Http("missing HTTP version".into()))?;
        let status_code: u16 = parts
            .next()
            .ok_or_else(|| FabricClientError::Http("missing HTTP status code".into()))?
            .parse()
            .map_err(|_| FabricClientError::Http("invalid numeric HTTP status code".into()))?;

        let headers = parse_headers(lines)?;
        let body = if let Some(raw_len) = headers.get("content-length") {
            let content_length: usize = raw_len.parse().map_err(|_| {
                FabricClientError::Http(format!("invalid Content-Length: {raw_len}"))
            })?;
            if content_length > MAX_BODY_BYTES {
                return Err(FabricClientError::Http(format!(
                    "HTTP body exceeds {MAX_BODY_BYTES} bytes"
                )));
            }
            let mut body = leftover;
            if content_length == 0 {
                body.clear();
            } else if body.len() > content_length {
                body.truncate(content_length);
            } else {
                let start = body.len();
                if start < content_length {
                    body.resize(content_length, 0);
                    stream.read_exact(&mut body[start..]).await?;
                }
            }
            body
        } else {
            let mut body = leftover;
            let mut buf = [0_u8; 4096];
            loop {
                let n = stream.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if body.len() + n > MAX_BODY_BYTES {
                    return Err(FabricClientError::Http(format!(
                        "HTTP body exceeds {MAX_BODY_BYTES} bytes"
                    )));
                }
                body.extend_from_slice(&buf[..n]);
            }
            body
        };

        Ok(HttpResponse { status_code, body })
    }

    fn decode_response<Resp: DeserializeOwned>(
        resp: HttpResponse,
    ) -> Result<Resp, FabricClientError> {
        if (200..300).contains(&resp.status_code) {
            Ok(serde_json::from_slice(&resp.body)?)
        } else if let Ok(api_err) = serde_json::from_slice::<ApiErrorResponse>(&resp.body) {
            Err(FabricClientError::Api {
                status: resp.status_code,
                code: api_err.code,
                message: api_err.error,
            })
        } else {
            Err(FabricClientError::Api {
                status: resp.status_code,
                code: "http_error".into(),
                message: String::from_utf8_lossy(&resp.body).into_owned(),
            })
        }
    }

    async fn exchange_unix<Resp: DeserializeOwned>(
        socket_path: &std::path::Path,
        timeout: Duration,
        method: &str,
        path: &str,
        auth_token: Option<&str>,
        body: &[u8],
    ) -> Result<Resp, FabricClientError> {
        let fut = async {
            let mut stream = UnixStream::connect(socket_path).await?;
            write_http_request(&mut stream, method, path, auth_token, body).await?;
            let resp = read_http_response(&mut stream).await?;
            decode_response(resp)
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| FabricClientError::Timeout(timeout))?
    }

    /// Outcome of cross-checking live routes via `GET /v1/routes`.
    enum LiveRoutesCheck {
        /// `GET /v1/routes` succeeded and partitioned out protected route IDs
        /// (`persistent == true || business_id != self.config.business_id`).
        Checked {
            live_routes: Vec<ListedFabricRoute>,
            protected_ids: HashSet<String>,
        },
        /// Legacy `fabricd` explicitly reported `GET /v1/routes` unsupported
        /// (HTTP 404 / 405 / 501); safe to fall back to local tracking.
        UnsupportedLegacy,
        /// Transient I/O, timeout, or 5xx error; callers must fail closed
        /// (defer deletes and recovery rather than acting blind).
        TransientFailure,
    }

    /// Snapshot carried from Step 1 into Step 2 of `reconcile_routes_unix` so
    /// Step 2 can re-verify adoption right before `POST /v1/routes/register`
    /// and defer blind re-registration of unchanged confirmed routes when
    /// `GET /v1/routes` was inconclusive.
    enum ReconcileLiveSnapshot {
        Checked(HashMap<String, ListedFabricRoute>),
        UnsupportedLegacy,
        TransientFailure,
    }

    impl FabricClientInner {
        fn upsert_live_route(&self, req: &RegisterRouteRequest, resp: &RegisterRouteResponse) {
            let active = ActiveFabricRoute {
                route_id: resp.route_id.clone(),
                protocol: req.protocol,
                target_node_id: req.target_node_id.clone(),
                target_addr: req.target_addr.clone(),
                local_listen_addr: resp.local_listen_addr,
                kernel_fastpath: resp.kernel_fastpath,
            };
            let avail_gen = self
                .live_routes
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .upsert(active);
            self.confirmed_route_specs
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(req.route_id.clone(), req.clone());
            let _ = self.route_event_tx.send(avail_gen);
        }

        fn remove_live_route(&self, route_id: &str) {
            let avail_gen = {
                let mut table = self.live_routes.write().unwrap_or_else(|e| e.into_inner());
                if table.remove(route_id).is_none() {
                    return;
                }
                table.availability_gen
            };
            let _ = self.route_event_tx.send(avail_gen);
        }

        fn clear_live_routes(&self) {
            self.live_routes
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }

        fn clear_confirmed_route_spec(&self, route_id: &str) {
            self.confirmed_route_specs
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(route_id);
        }

        fn clear_all_confirmed_route_specs(&self) {
            self.confirmed_route_specs
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }

        fn is_confirmed_route_spec(&self, req: &RegisterRouteRequest) -> bool {
            self.confirmed_route_specs
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(&req.route_id)
                .is_some_and(|confirmed| route_spec_matches(confirmed, req))
        }

        fn has_live_route(&self, route_id: &str) -> bool {
            self.live_routes
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(route_id)
        }

        /// Adopt an already-live route returned by `GET /v1/routes` into the local
        /// `live_routes` cache when its spec matches `req`, `req` was previously
        /// confirmed by `POST /v1/routes/register`, and it carries a valid
        /// loopback listener address — avoiding an unnecessary re-registration that
        /// would rotate the ephemeral UDP listener port and disrupt sibling flows,
        /// while refusing to adopt an old listener whose unlisted fields (such as
        /// `egress_if`) were never confirmed for a replacement spec.
        fn try_adopt_listed_live_route(
            &self,
            req: &RegisterRouteRequest,
            live: &ListedFabricRoute,
        ) -> bool {
            if !self.is_confirmed_route_spec(req) {
                return false;
            }
            if live.route_id != req.route_id || live.protocol != req.protocol {
                return false;
            }
            if !live.target_addr.is_empty() && live.target_addr != req.target_addr {
                return false;
            }
            if !live.target_node_id.is_empty() && live.target_node_id != req.target_node_id {
                return false;
            }
            let Some(addr) = live.local_listen_addr else {
                return false;
            };
            if addr.port() == 0 {
                return false;
            }
            if let Some(expected_bind) = req.bind_local
                && expected_bind != addr
            {
                return false;
            }
            let active = ActiveFabricRoute {
                route_id: req.route_id.clone(),
                protocol: req.protocol,
                target_node_id: req.target_node_id.clone(),
                target_addr: req.target_addr.clone(),
                local_listen_addr: addr,
                kernel_fastpath: live.kernel_fastpath,
            };
            self.live_routes
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .upsert(active);
            true
        }

        async fn request_empty<Resp: DeserializeOwned>(
            &self,
            method: &str,
            path: &str,
        ) -> Result<Resp, FabricClientError> {
            exchange_unix(
                &self.config.socket_path,
                self.config.io_timeout,
                method,
                path,
                self.config.auth_token.as_deref(),
                &[],
            )
            .await
        }

        async fn request_json<Req: Serialize, Resp: DeserializeOwned>(
            &self,
            method: &str,
            path: &str,
            payload: &Req,
        ) -> Result<Resp, FabricClientError> {
            self.request_json_with_timeout(method, path, payload, self.config.io_timeout)
                .await
        }

        async fn request_json_with_timeout<Req: Serialize, Resp: DeserializeOwned>(
            &self,
            method: &str,
            path: &str,
            payload: &Req,
            timeout: Duration,
        ) -> Result<Resp, FabricClientError> {
            let body = serde_json::to_vec(payload)?;
            exchange_unix(
                &self.config.socket_path,
                timeout,
                method,
                path,
                self.config.auth_token.as_deref(),
                &body,
            )
            .await
        }

        /// Keep parallel lane RPCs outside op_lock. When they all report the
        /// same stale lease, only the first caller should replace it.
        async fn request_trunk<Req: Serialize, Resp: DeserializeOwned>(
            &self,
            path: &str,
            business_id: &str,
            payload: &Req,
            timeout: Duration,
        ) -> Result<Resp, FabricClientError> {
            let lease = self.lease.lock().await.lease_id.clone();
            let sent_lease = match lease {
                Some(id) => id,
                None => self.ensure_registered_inner().await?.lease_id,
            };
            let err = match self
                .request_json_with_timeout("POST", path, payload, timeout)
                .await
            {
                Err(err)
                    if business_id == self.config.business_id
                        && err.needs_trunk_re_register(business_id) =>
                {
                    err
                }
                other => return other,
            };
            {
                let _op = self.op_lock.lock().await;
                if self.shutting_down.load(Ordering::Acquire) {
                    return Err(err);
                }
                let current = self.lease.lock().await.lease_id.clone();
                if current.is_none_or(|id| id == sent_lease) {
                    self.register_business_locked(true).await?;
                }
            }
            self.request_json_with_timeout("POST", path, payload, timeout)
                .await
        }

        async fn register_business_locked(
            &self,
            replay_routes: bool,
        ) -> Result<RegisterBusinessResponse, FabricClientError> {
            self.register_business_locked_with_deadline(replay_routes, None)
                .await
        }

        async fn register_business_locked_with_deadline(
            &self,
            replay_routes: bool,
            deadline: Option<Instant>,
        ) -> Result<RegisterBusinessResponse, FabricClientError> {
            // Immediately drop stale local_listen_addr entries before re-registration & replay
            // so hot-path dials never attempt dead ephemeral ports from a prior fabricd process.
            if replay_routes {
                self.clear_live_routes();
                self.clear_all_confirmed_route_specs();
            }
            let (policy, snap_gen) = {
                let guard = self.policy.read().await;
                (guard.policy.clone(), guard.policy_gen)
            };
            let req = RegisterBusinessRequest {
                business_id: self.config.business_id.clone(),
                display_name: self.config.display_name.clone(),
                auth_token: self.config.auth_token.clone().unwrap_or_default(),
                allowed_targets: policy.allowed_targets,
                allowed_peers: policy.allowed_peers,
                eligible_links: policy.eligible_links,
                default_traffic_class: policy.default_traffic_class,
                quota_share_pct: policy.quota_share_pct.min(100),
            };
            let reg_timeout = match deadline {
                Some(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(FabricClientError::Timeout(RECONCILE_OVERALL_DEADLINE));
                    }
                    self.config.io_timeout.min(rem)
                }
                None => self.config.io_timeout,
            };
            let resp: RegisterBusinessResponse = self
                .request_json_with_timeout("POST", "/v1/businesses/register", &req, reg_timeout)
                .await?;
            {
                let mut lease = self.lease.lock().await;
                lease.lease_id = Some(resp.lease_id.clone());
                lease.ttl_secs = resp.ttl_secs;
                lease.registered_policy_gen = snap_gen;
            }
            if replay_routes && !self.shutting_down.load(Ordering::Acquire) {
                // `fabricd` lost prior in-memory routes on restart/eviction, so any pending
                // deletes from the old daemon instance are already gone.
                self.pending_deletes.lock().await.clear();
                let mut routes: Vec<RegisterRouteRequest> = self
                    .tracked_routes
                    .lock()
                    .await
                    .values()
                    .cloned()
                    .collect();
                routes.sort_by(|a, b| a.route_id.cmp(&b.route_id));
                for route_req in routes {
                    if self.shutting_down.load(Ordering::Acquire) {
                        break;
                    }
                    let replay_timeout = match deadline {
                        Some(dl) => {
                            let rem = dl.saturating_duration_since(Instant::now());
                            if rem.is_zero() {
                                tracing::warn!(
                                    route_id = %route_req.route_id,
                                    "fabric_client: reconcile deadline expired during route replay; deferring remainder to heartbeat recovery"
                                );
                                break;
                            }
                            self.config.io_timeout.min(rem)
                        }
                        None => self.config.io_timeout,
                    };
                    match self
                        .request_json_with_timeout::<_, RegisterRouteResponse>(
                            "POST",
                            "/v1/routes/register",
                            &route_req,
                            replay_timeout,
                        )
                        .await
                    {
                        Ok(route_resp) => {
                            if !self.shutting_down.load(Ordering::Acquire) {
                                self.upsert_live_route(&route_req, &route_resp);
                            }
                        }
                        Err(e) => {
                            tracing::warn!(
                                route_id = %route_req.route_id,
                                target = %route_req.target_addr,
                                error = %e,
                                "fabric_client: failed to replay L4 route after fabricd re-registration"
                            );
                        }
                    }
                }
            }
            Ok(resp)
        }

        async fn ensure_registered_locked(
            &self,
        ) -> Result<RegisterBusinessResponse, FabricClientError> {
            self.ensure_registered_locked_with_deadline(None).await
        }

        async fn ensure_registered_locked_with_deadline(
            &self,
            deadline: Option<Instant>,
        ) -> Result<RegisterBusinessResponse, FabricClientError> {
            if self.shutting_down.load(Ordering::Acquire) {
                return Err(FabricClientError::InvalidRequest(
                    "fabric client is shutting down".into(),
                ));
            }
            let current_gen = self.policy.read().await.policy_gen;
            {
                let lease = self.lease.lock().await;
                if let Some(ref lease_id) = lease.lease_id
                    && lease.registered_policy_gen == current_gen
                {
                    return Ok(RegisterBusinessResponse {
                        lease_id: lease_id.clone(),
                        ttl_secs: lease.ttl_secs,
                    });
                }
            }
            self.register_business_locked_with_deadline(false, deadline)
                .await
        }

        async fn ensure_registered_inner(
            &self,
        ) -> Result<RegisterBusinessResponse, FabricClientError> {
            let _op = self.op_lock.lock().await;
            self.ensure_registered_locked().await
        }

        async fn delete_route_request_with_timeout(
            &self,
            route_id: &str,
            timeout: Duration,
        ) -> Result<UnregisterRouteResponse, FabricClientError> {
            let path = format!("/v1/routes/{route_id}");
            let body = UnregisterRouteRequest {
                business_id: self.config.business_id.clone(),
                route_id: route_id.to_owned(),
            };
            let payload = serde_json::to_vec(&body)?;
            exchange_unix(
                &self.config.socket_path,
                timeout,
                "DELETE",
                &path,
                self.config.auth_token.as_deref(),
                &payload,
            )
            .await
        }

        async fn delete_route_request(
            &self,
            route_id: &str,
        ) -> Result<UnregisterRouteResponse, FabricClientError> {
            self.delete_route_request_with_timeout(route_id, self.config.io_timeout)
                .await
        }

        /// Re-register desired routes that are missing from `live_routes` (for example after a
        /// data-plane `ECONNREFUSED` invalidation or a transient replay failure while the lease
        /// remained valid) and flush any pending deletes, WITHOUT touching healthy live routes.
        async fn heal_missing_live_routes_and_pending_deletes(&self) {
            if self.shutting_down.load(Ordering::Acquire) {
                return;
            }
            let needs_work = {
                let pending = !self.pending_deletes.lock().await.is_empty();
                if pending {
                    true
                } else {
                    let tracked = self.tracked_routes.lock().await;
                    let live = self.live_routes.read().unwrap_or_else(|e| e.into_inner());
                    tracked.keys().any(|id| !live.contains(id))
                }
            };
            if !needs_work {
                return;
            }

            let _op = self.op_lock.lock().await;
            if self.shutting_down.load(Ordering::Acquire) {
                return;
            }
            let deadline = Instant::now() + RECONCILE_OVERALL_DEADLINE;

            let mut to_delete: Vec<String> = self
                .pending_deletes
                .lock()
                .await
                .iter()
                .cloned()
                .collect();
            to_delete.sort();

            let mut missing: Vec<RegisterRouteRequest> = {
                let tracked = self.tracked_routes.lock().await;
                let live = self.live_routes.read().unwrap_or_else(|e| e.into_inner());
                tracked
                    .iter()
                    .filter(|(id, _)| !live.contains(id))
                    .map(|(_, req)| req.clone())
                    .collect()
            };
            missing.sort_by(|a, b| a.route_id.cmp(&b.route_id));

            if !to_delete.is_empty() || !missing.is_empty() {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return;
                }
                match self
                    .fetch_live_routes_and_protected(self.config.io_timeout.min(rem))
                    .await
                {
                    LiveRoutesCheck::Checked {
                        live_routes,
                        protected_ids,
                    } => {
                        if !protected_ids.is_empty() {
                            self.scrub_protected_local_state(&protected_ids).await;
                            to_delete.retain(|id| !protected_ids.contains(id));
                            missing.retain(|req| !protected_ids.contains(&req.route_id));
                        }
                        if !missing.is_empty() {
                            let live_by_id: HashMap<&str, &ListedFabricRoute> = live_routes
                                .iter()
                                .filter(|r| !protected_ids.contains(&r.route_id))
                                .map(|r| (r.route_id.as_str(), r))
                                .collect();
                            missing.retain(|req| {
                                if let Some(live) = live_by_id.get(req.route_id.as_str())
                                    && self.try_adopt_listed_live_route(req, live)
                                {
                                    tracing::debug!(
                                        route_id = %req.route_id,
                                        local_listen_addr = ?live.local_listen_addr,
                                        "fabric_client: adopted existing live route from GET /v1/routes without rotating listener port"
                                    );
                                    false
                                } else {
                                    true
                                }
                            });
                        }
                    }
                    LiveRoutesCheck::UnsupportedLegacy => {}
                    LiveRoutesCheck::TransientFailure => {
                        // Fail closed: defer pending deletes and missing-route recovery
                        // until `GET /v1/routes` is reachable again.
                        return;
                    }
                }
            }

            for stale_id in to_delete {
                if self.shutting_down.load(Ordering::Acquire) || Instant::now() >= deadline {
                    break;
                }
                match self.delete_route_request(&stale_id).await {
                    Ok(_) | Err(FabricClientError::Api { status: 404, .. }) => {
                        self.pending_deletes.lock().await.remove(&stale_id);
                    }
                    Err(e) => {
                        tracing::debug!(
                            route_id = %stale_id,
                            error = %e,
                            "fabric_client: pending route cleanup retry failed"
                        );
                    }
                }
            }

            for req in missing {
                if self.shutting_down.load(Ordering::Acquire) || Instant::now() >= deadline {
                    break;
                }
                match self
                    .request_json::<_, RegisterRouteResponse>("POST", "/v1/routes/register", &req)
                    .await
                {
                    Ok(resp) => {
                        if !self.shutting_down.load(Ordering::Acquire) {
                            self.upsert_live_route(&req, &resp);
                        }
                    }
                    Err(err)
                        if err.needs_re_register() && !self.shutting_down.load(Ordering::Acquire) =>
                    {
                        let _ = self.register_business_locked(true).await;
                        break;
                    }
                    Err(e) => {
                        tracing::debug!(
                            route_id = %req.route_id,
                            target = %req.target_addr,
                            error = %e,
                            "fabric_client: failed to restore invalidated L4 route; will retry on next heartbeat"
                        );
                    }
                }
            }
        }

        async fn heartbeat_once_inner(&self) -> Result<HeartbeatResponse, FabricClientError> {
            let current_lease = { self.lease.lock().await.lease_id.clone() };
            let sent_lease_id = match current_lease {
                Some(id) => id,
                None => self.ensure_registered_inner().await?.lease_id,
            };

            let req = HeartbeatRequest {
                business_id: self.config.business_id.clone(),
                lease_id: sent_lease_id.clone(),
            };
            match self
                .request_json::<_, HeartbeatResponse>("POST", "/v1/businesses/heartbeat", &req)
                .await
            {
                Ok(resp) => {
                    {
                        let mut lease = self.lease.lock().await;
                        if lease.lease_id.as_deref() == Some(resp.lease_id.as_str())
                            || lease.lease_id.is_none()
                        {
                            lease.lease_id = Some(resp.lease_id.clone());
                            lease.ttl_secs = resp.ttl_secs;
                        }
                    }
                    self.heal_missing_live_routes_and_pending_deletes().await;
                    Ok(resp)
                }
                Err(err)
                    if err.needs_re_register() && !self.shutting_down.load(Ordering::Acquire) =>
                {
                    // Synchronize lease-loss recovery under `op_lock` and compare `sent_lease_id`
                    // against the current lease so overlapping periodic + data-plane heartbeats
                    // NEVER clobber or replace routes already recovered by a sibling caller!
                    let fresh_lease_id = {
                        let _op = self.op_lock.lock().await;
                        if self.shutting_down.load(Ordering::Acquire) {
                            return Err(err);
                        }
                        let active_lease = self.lease.lock().await.lease_id.clone();
                        if let Some(ref current) = active_lease
                            && current != &sent_lease_id
                        {
                            current.clone()
                        } else {
                            tracing::info!(
                                error = %err,
                                business_id = %self.config.business_id,
                                "fabric_client: fabricd lost lease (restart or eviction); re-registering"
                            );
                            self.register_business_locked(true).await?.lease_id
                        }
                    };
                    if self.shutting_down.load(Ordering::Acquire) {
                        return Err(FabricClientError::InvalidRequest(
                            "fabric client is shutting down".into(),
                        ));
                    }
                    let retry_req = HeartbeatRequest {
                        business_id: self.config.business_id.clone(),
                        lease_id: fresh_lease_id,
                    };
                    let resp: HeartbeatResponse = self
                        .request_json("POST", "/v1/businesses/heartbeat", &retry_req)
                        .await?;
                    {
                        let mut lease = self.lease.lock().await;
                        if lease.lease_id.as_deref() == Some(resp.lease_id.as_str())
                            || lease.lease_id.is_none()
                        {
                            lease.lease_id = Some(resp.lease_id.clone());
                            lease.ttl_secs = resp.ttl_secs;
                        }
                    }
                    self.heal_missing_live_routes_and_pending_deletes().await;
                    Ok(resp)
                }
                Err(err) => {
                    if let FabricClientError::Io(ref io_err) = err
                        && matches!(
                            io_err.kind(),
                            ErrorKind::ConnectionRefused
                                | ErrorKind::NotFound
                                | ErrorKind::ConnectionReset
                                | ErrorKind::BrokenPipe
                        )
                    {
                        let _op = self.op_lock.lock().await;
                        if self.lease.lock().await.lease_id.as_deref()
                            == Some(sent_lease_id.as_str())
                        {
                            self.clear_live_routes();
                        }
                    }
                    Err(err)
                }
            }
        }

        async fn fetch_node_quota_status_inner(
            &self,
        ) -> Result<NodeQuotaStatusResponse, FabricClientError> {
            let status: NodeQuotaStatusResponse = self.request_empty("GET", "/v1/status").await?;
            self.hard_exhausted
                .store(status.hard_exhausted, Ordering::Release);
            {
                let mut cached = self
                    .last_quota_status
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                *cached = Some(status.clone());
            }
            let hook = self
                .quota_sync_hook
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(cb) = hook {
                cb(&status);
            }
            Ok(status)
        }

        async fn list_routes_with_timeout(
            &self,
            timeout: Duration,
        ) -> Result<Vec<ListedFabricRoute>, FabricClientError> {
            let resp: ListRoutesResponse = exchange_unix(
                &self.config.socket_path,
                timeout,
                "GET",
                "/v1/routes",
                self.config.auth_token.as_deref(),
                &[],
            )
            .await?;
            Ok(resp.routes)
        }

        /// Query `GET /v1/routes` and classify into verified live/protected routes,
        /// explicit legacy daemon unsupported (`404`/`405`/`501`), or transient failure
        /// (fail-closed).
        async fn fetch_live_routes_and_protected(&self, timeout: Duration) -> LiveRoutesCheck {
            match self.list_routes_with_timeout(timeout).await {
                Ok(live_routes) => {
                    let protected_ids: HashSet<String> = live_routes
                        .iter()
                        .filter(|r| r.persistent || r.business_id != self.config.business_id)
                        .map(|r| r.route_id.clone())
                        .collect();
                    LiveRoutesCheck::Checked {
                        live_routes,
                        protected_ids,
                    }
                }
                Err(FabricClientError::Api {
                    status: 404 | 405 | 501,
                    ..
                }) => {
                    tracing::debug!(
                        "fabric_client: legacy fabricd does not expose GET /v1/routes; using local route tracking"
                    );
                    LiveRoutesCheck::UnsupportedLegacy
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "fabric_client: transient GET /v1/routes failure; failing closed on destructive/recovery route operations"
                    );
                    LiveRoutesCheck::TransientFailure
                }
            }
        }

        /// Unconditionally scrub protected route IDs (`persistent` or owned by a foreign
        /// business) from all three local collections (`pending_deletes`, `tracked_routes`,
        /// `live_routes`) so they are never deleted, replayed, or overwritten.
        async fn scrub_protected_local_state(&self, protected_ids: &HashSet<String>) {
            let mut pending = self.pending_deletes.lock().await;
            let mut tracked = self.tracked_routes.lock().await;
            for pid in protected_ids {
                pending.remove(pid);
                tracked.remove(pid);
                self.remove_live_route(pid);
                self.clear_confirmed_route_spec(pid);
            }
        }

        async fn current_heartbeat_interval(&self) -> Duration {
            if let Some(override_iv) = self.config.heartbeat_interval_override {
                return override_iv.max(Duration::from_millis(10));
            }
            let ttl = self.lease.lock().await.ttl_secs;
            let effective_ttl = if ttl == 0 { 60 } else { ttl };
            heartbeat_interval_for_ttl(effective_ttl)
        }
    }

    pub(super) async fn detect_and_connect_unix(
        config: FabricClientConfig,
    ) -> Option<Arc<FabricClientInner>> {
        if config.disabled {
            tracing::debug!("fabric_client: disabled via {ENV_FABRIC_DISABLED}");
            return None;
        }
        if !tokio::fs::try_exists(&config.socket_path)
            .await
            .unwrap_or(false)
        {
            tracing::debug!(
                socket = %config.socket_path.display(),
                "fabric_client: fabricd Unix socket not present; using built-in relay"
            );
            return None;
        }

        let health: HealthResponse = match exchange_unix(
            &config.socket_path,
            config.io_timeout,
            "GET",
            "/v1/health",
            config.auth_token.as_deref(),
            &[],
        )
        .await
        {
            Ok(h) => h,
            Err(e) => {
                tracing::debug!(
                    socket = %config.socket_path.display(),
                    error = %e,
                    "fabric_client: fabricd health probe failed; falling back to built-in relay"
                );
                return None;
            }
        };

        if health.protocol != PROTOCOL_VERSION || health.status != "ok" {
            tracing::debug!(
                socket = %config.socket_path.display(),
                status = %health.status,
                protocol = %health.protocol,
                "fabric_client: incompatible fabricd health response; falling back to built-in relay"
            );
            return None;
        }

        tracing::info!(
            socket = %config.socket_path.display(),
            node_id = %health.node_id,
            version = %health.version,
            dataplane = %health.dataplane_name,
            kernel_fastpath = health.kernel_fastpath,
            "fabric_client: connected to local HarborFabric daemon"
        );

        let (cancel_tx, _cancel_rx) = watch::channel(false);
        let (route_event_tx, _route_event_rx) = watch::channel(0u64);
        Some(Arc::new(FabricClientInner {
            config,
            health,
            policy: RwLock::new(PolicyState::default()),
            op_lock: Mutex::new(()),
            lease: Mutex::new(LeaseState::default()),
            tracked_routes: Mutex::new(HashMap::new()),
            pending_deletes: Mutex::new(HashSet::new()),
            live_routes: std::sync::RwLock::new(LiveRouteTable::default()),
            confirmed_route_specs: std::sync::RwLock::new(HashMap::new()),
            hard_exhausted: AtomicBool::new(false),
            last_quota_status: std::sync::RwLock::new(None),
            quota_sync_hook: std::sync::RwLock::new(None),
            shutting_down: AtomicBool::new(false),
            cancel_tx,
            route_event_tx,
            heartbeat_task: std::sync::Mutex::new(None),
            recovery_state: std::sync::Mutex::new(RecoveryState::default()),
        }))
    }

    pub(super) async fn register_route_unix(
        inner: &FabricClientInner,
        mut req: RegisterRouteRequest,
    ) -> Result<RegisterRouteResponse, FabricClientError> {
        if !is_valid_route_id(&req.route_id) {
            return Err(FabricClientError::InvalidRouteId(req.route_id));
        }
        if inner.shutting_down.load(Ordering::Acquire) {
            return Err(FabricClientError::InvalidRequest(
                "fabric client is shutting down".into(),
            ));
        }
        if req.business_id.trim().is_empty() {
            req.business_id = inner.config.business_id.clone();
        }

        let _op = inner.op_lock.lock().await;
        if inner.shutting_down.load(Ordering::Acquire) {
            return Err(FabricClientError::InvalidRequest(
                "fabric client is shutting down".into(),
            ));
        }
        inner.ensure_registered_locked().await?;

        let resp = match inner
            .request_json::<_, RegisterRouteResponse>("POST", "/v1/routes/register", &req)
            .await
        {
            Ok(resp) => resp,
            Err(err) if err.needs_re_register() && !inner.shutting_down.load(Ordering::Acquire) => {
                let _ = inner.register_business_locked(true).await?;
                if inner.shutting_down.load(Ordering::Acquire) {
                    return Err(FabricClientError::InvalidRequest(
                        "fabric client is shutting down".into(),
                    ));
                }
                inner
                    .request_json::<_, RegisterRouteResponse>("POST", "/v1/routes/register", &req)
                    .await?
            }
            Err(err) => return Err(err),
        };

        let route_id = req.route_id.clone();
        inner.pending_deletes.lock().await.remove(&route_id);
        inner
            .tracked_routes
            .lock()
            .await
            .insert(route_id.clone(), req.clone());

        // If `shutdown()` began while `POST /v1/routes/register` was in flight, tear the
        // freshly registered route down immediately so it can never be orphaned. Record it in
        // `pending_deletes` if `DELETE` fails so `shutdown()` retries cleanup once `op_lock` drops.
        if inner.shutting_down.load(Ordering::Acquire) {
            inner.remove_live_route(&route_id);
            inner.tracked_routes.lock().await.remove(&route_id);
            match inner.delete_route_request(&route_id).await {
                Ok(_)
                | Err(FabricClientError::Api {
                    status: 404,
                    ..
                }) => {}
                Err(e) => {
                    inner.pending_deletes.lock().await.insert(route_id.clone());
                    tracing::debug!(
                        route_id = %route_id,
                        error = %e,
                        "fabric_client: immediate teardown during concurrent shutdown failed; deferring retry to shutdown()"
                    );
                }
            }
            return Err(FabricClientError::InvalidRequest(
                "fabric client is shutting down".into(),
            ));
        }

        inner.upsert_live_route(&req, &resp);
        Ok(resp)
    }

    pub(super) async fn unregister_route_unix(
        inner: &FabricClientInner,
        route_id: &str,
    ) -> Result<UnregisterRouteResponse, FabricClientError> {
        if !is_valid_route_id(route_id) {
            return Err(FabricClientError::InvalidRouteId(route_id.to_owned()));
        }
        let _op = inner.op_lock.lock().await;
        // Stop routing new data-plane connections and remove from desired `tracked_routes`
        // immediately so lease replay NEVER resurrects an unregistered route.
        inner.remove_live_route(route_id);
        inner.clear_confirmed_route_spec(route_id);
        inner.tracked_routes.lock().await.remove(route_id);
        let res = inner.delete_route_request(route_id).await;
        match &res {
            Ok(_)
            | Err(FabricClientError::Api {
                status: 404,
                ..
            }) => {
                inner.pending_deletes.lock().await.remove(route_id);
            }
            Err(_) => {
                // Keep route in `pending_deletes` so a later heartbeat or `shutdown()` cleans it up
                // without replaying it on lease recovery.
                inner.pending_deletes.lock().await.insert(route_id.to_owned());
            }
        }
        res
    }

    pub(super) async fn reconcile_routes_unix(
        inner: &FabricClientInner,
        managed_prefixes: Option<&[&str]>,
        desired: Vec<RegisterRouteRequest>,
    ) -> Result<ReconcileReport, FabricClientError> {
        if inner.shutting_down.load(Ordering::Acquire) {
            return Err(FabricClientError::InvalidRequest(
                "fabric client is shutting down".into(),
            ));
        }

        let _op = inner.op_lock.lock().await;
        if inner.shutting_down.load(Ordering::Acquire) {
            return Err(FabricClientError::InvalidRequest(
                "fabric client is shutting down".into(),
            ));
        }
        inner.ensure_registered_locked().await?;

        let deadline = Instant::now() + RECONCILE_OVERALL_DEADLINE;
        let mut report = ReconcileReport::default();
        let mut desired_map: BTreeMap<String, RegisterRouteRequest> = BTreeMap::new();
        for mut req in desired {
            if !is_valid_route_id(&req.route_id) {
                tracing::warn!(
                    route_id = %req.route_id,
                    "fabric_client: skipping invalid route_id during reconcile"
                );
                report.failed += 1;
                continue;
            }
            if let Some(prefixes) = managed_prefixes
                && !prefixes.iter().any(|p| req.route_id.starts_with(p))
            {
                tracing::warn!(
                    route_id = %req.route_id,
                    "fabric_client: rejecting desired route outside managed prefix boundary"
                );
                report.failed += 1;
                continue;
            }
            if req.business_id.trim().is_empty() {
                req.business_id = inner.config.business_id.clone();
            }
            if let Some(existing) = desired_map.get(&req.route_id) {
                if !route_spec_matches(existing, &req) {
                    tracing::warn!(
                        route_id = %req.route_id,
                        "fabric_client: rejecting conflicting duplicate route_id during reconcile"
                    );
                    report.failed += 1;
                }
                continue;
            }
            desired_map.insert(req.route_id.clone(), req);
        }

        // 1. Unregister routes that are no longer in `desired_map` (scoped to `managed_prefixes`
        //    when provided) plus any in-scope `pending_deletes`, BEFORE registering replacements.
        let mut stale_ids: BTreeSet<String> = {
            let tracked = inner.tracked_routes.lock().await;
            tracked
                .keys()
                .filter(|id| {
                    let in_scope = match managed_prefixes {
                        Some(prefixes) => prefixes.iter().any(|p| id.starts_with(p)),
                        None => true,
                    };
                    in_scope && !desired_map.contains_key(id.as_str())
                })
                .cloned()
                .collect()
        };
        {
            let pending = inner.pending_deletes.lock().await;
            for id in pending.iter() {
                let in_scope = match managed_prefixes {
                    Some(prefixes) => prefixes.iter().any(|p| id.starts_with(p)),
                    None => true,
                };
                if in_scope && !desired_map.contains_key(id.as_str()) {
                    stale_ids.insert(id.clone());
                }
            }
        }
        // Cross-check live routes in `fabricd` (`GET /v1/routes`):
        // 1. Checked: unconditionally scrub persistent/foreign routes from all local
        //    collections (`pending_deletes`, `tracked_routes`, `live_routes`), skip
        //    deleting OR registering them, and for managed reconciles add orphaned
        //    non-persistent routes owned by this business to `stale_ids`.
        // 2. UnsupportedLegacy (404/405/501): fall back cleanly to local diff.
        // 3. TransientFailure: fail closed on deletion — defer `stale_ids` into
        //    `pending_deletes` without sending `DELETE /v1/routes/{id}` blind.
        let mut reconcile_live = {
            let rem = deadline.saturating_duration_since(Instant::now());
            let live_check = if rem.is_zero() {
                LiveRoutesCheck::TransientFailure
            } else {
                inner
                    .fetch_live_routes_and_protected(inner.config.io_timeout.min(rem))
                    .await
            };
            match live_check {
                LiveRoutesCheck::Checked {
                    live_routes,
                    protected_ids,
                } => {
                    // Evict any locally cached in-scope route that vanished from `fabricd`'s
                    // live listing (or drifted in protocol/target) so Step 2 immediately
                    // re-registers it instead of treating the stale cache entry as healthy.
                    let live_by_id: HashMap<String, ListedFabricRoute> = live_routes
                        .iter()
                        .filter(|r| !protected_ids.contains(&r.route_id))
                        .map(|r| (r.route_id.clone(), r.clone()))
                        .collect();
                    let evicted_ids: Vec<String> = inner
                        .live_routes
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .snapshot()
                        .into_iter()
                        .filter(|cached| {
                            let in_scope = match managed_prefixes {
                                Some(prefixes) => {
                                    prefixes.iter().any(|p| cached.route_id.starts_with(p))
                                }
                                None => true,
                            };
                            if !in_scope {
                                return false;
                            }
                            match live_by_id.get(cached.route_id.as_str()) {
                                None => true,
                                Some(live) => {
                                    live.protocol != cached.protocol
                                        || (!live.target_addr.is_empty()
                                            && live.target_addr != cached.target_addr)
                                        || (!live.target_node_id.is_empty()
                                            && live.target_node_id != cached.target_node_id)
                                }
                            }
                        })
                        .map(|r| r.route_id)
                        .collect();
                    for id in evicted_ids {
                        inner.remove_live_route(&id);
                    }
                    // Adopt any desired route whose local cache entry was evicted/invalidated
                    // but which is STILL live with a valid bind_addr on `fabricd`, so Step 2
                    // preserves the existing UDP/TCP listener port instead of rotating it.
                    {
                        let tracked = inner.tracked_routes.lock().await;
                        for (route_id, desired_req) in &desired_map {
                            if inner.has_live_route(route_id) {
                                continue;
                            }
                            let Some(prev) = tracked.get(route_id) else {
                                continue;
                            };
                            if !route_spec_matches(prev, desired_req) {
                                continue;
                            }
                            if let Some(live) = live_by_id.get(route_id.as_str())
                                && inner.try_adopt_listed_live_route(desired_req, live)
                            {
                                tracing::debug!(
                                    route_id = %route_id,
                                    local_listen_addr = ?live.local_listen_addr,
                                    "fabric_client: adopted existing live route during reconcile without re-registering"
                                );
                            }
                        }
                    }
                    if let Some(prefixes) = managed_prefixes {
                        for route in &live_routes {
                            if protected_ids.contains(&route.route_id)
                                || !is_valid_route_id(&route.route_id)
                            {
                                continue;
                            }
                            if prefixes.iter().any(|p| route.route_id.starts_with(p))
                                && !desired_map.contains_key(route.route_id.as_str())
                            {
                                stale_ids.insert(route.route_id.clone());
                            }
                        }
                    }
                    if !protected_ids.is_empty() {
                        inner.scrub_protected_local_state(&protected_ids).await;
                        for pid in &protected_ids {
                            stale_ids.remove(pid);
                            if desired_map.remove(pid.as_str()).is_some() {
                                tracing::warn!(
                                    route_id = %pid,
                                    "fabric_client: refusing to overwrite persistent or foreign-business route during reconcile"
                                );
                                report.failed += 1;
                            }
                        }
                    }
                    ReconcileLiveSnapshot::Checked(live_by_id)
                }
                LiveRoutesCheck::UnsupportedLegacy => ReconcileLiveSnapshot::UnsupportedLegacy,
                LiveRoutesCheck::TransientFailure => {
                    if !stale_ids.is_empty() {
                        let deferred = stale_ids.len();
                        let mut pending = inner.pending_deletes.lock().await;
                        let mut tracked = inner.tracked_routes.lock().await;
                        for stale_id in std::mem::take(&mut stale_ids) {
                            inner.remove_live_route(&stale_id);
                            inner.clear_confirmed_route_spec(&stale_id);
                            tracked.remove(&stale_id);
                            pending.insert(stale_id);
                        }
                        report.failed += deferred;
                    }
                    ReconcileLiveSnapshot::TransientFailure
                }
            }
        };

        let stale_list: Vec<String> = stale_ids.into_iter().collect();
        for (idx, stale_id) in stale_list.iter().enumerate() {
            if inner.shutting_down.load(Ordering::Acquire) {
                return Err(FabricClientError::InvalidRequest(
                    "fabric client is shutting down".into(),
                ));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let skipped = stale_list.len().saturating_sub(idx);
                tracing::warn!(
                    skipped,
                    "fabric_client: reconcile overall deadline exceeded during stale route cleanup; deferring remainder"
                );
                for rem_id in &stale_list[idx..] {
                    inner.remove_live_route(rem_id);
                    inner.clear_confirmed_route_spec(rem_id);
                    inner.tracked_routes.lock().await.remove(rem_id);
                    inner.pending_deletes.lock().await.insert(rem_id.clone());
                }
                report.failed += skipped;
                break;
            }
            inner.remove_live_route(stale_id);
            inner.clear_confirmed_route_spec(stale_id);
            inner.tracked_routes.lock().await.remove(stale_id);
            let rpc_timeout = inner.config.io_timeout.min(remaining);
            match inner
                .delete_route_request_with_timeout(stale_id, rpc_timeout)
                .await
            {
                Ok(_) => {
                    inner.pending_deletes.lock().await.remove(stale_id);
                    report.unregistered += 1;
                }
                Err(ref err) if err.needs_re_register() => {
                    // `fabricd` lost the business lease (restart/eviction): every previously
                    // bound loopback listener is gone, so clear `live_routes`, pending deletes,
                    // and lease state so Step 2 re-registers the business and all desired routes.
                    inner.clear_live_routes();
                    inner.clear_all_confirmed_route_specs();
                    reconcile_live = ReconcileLiveSnapshot::Checked(HashMap::new());
                    inner.pending_deletes.lock().await.clear();
                    inner.lease.lock().await.lease_id = None;
                    report.unregistered += 1;
                }
                Err(FabricClientError::Api { status: 404, .. }) => {
                    inner.pending_deletes.lock().await.remove(stale_id);
                    report.unregistered += 1;
                }
                Err(e) => {
                    inner.pending_deletes.lock().await.insert(stale_id.clone());
                    tracing::warn!(
                        route_id = %stale_id,
                        error = %e,
                        "fabric_client: failed to unregister stale L4 route during reconcile; deferred to pending_deletes"
                    );
                    report.failed += 1;
                }
            }
        }

        // If Step 1 observed lease loss, re-register business before reconciling desired routes.
        inner.ensure_registered_locked_with_deadline(Some(deadline)).await?;

        // 2. Register new routes or update changed/missing-live routes; skip unchanged live routes
        //    with zero RPCs. Tolerate per-route failures without disturbing sibling routes.
        let desired_entries: Vec<(String, RegisterRouteRequest)> =
            desired_map.into_iter().collect();
        for (idx, (route_id, desired_req)) in desired_entries.iter().enumerate() {
            if inner.shutting_down.load(Ordering::Acquire) {
                return Err(FabricClientError::InvalidRequest(
                    "fabric client is shutting down".into(),
                ));
            }
            let existing = inner.tracked_routes.lock().await.get(route_id).cloned();
            let spec_unchanged = existing
                .as_ref()
                .is_some_and(|prev| route_spec_matches(prev, desired_req));
            if spec_unchanged && inner.has_live_route(route_id) {
                report.kept += 1;
                continue;
            }
            if spec_unchanged {
                match &reconcile_live {
                    ReconcileLiveSnapshot::Checked(listed_by_id) => {
                        if let Some(live) = listed_by_id.get(route_id.as_str())
                            && inner.try_adopt_listed_live_route(desired_req, live)
                        {
                            tracing::debug!(
                                route_id = %route_id,
                                local_listen_addr = ?live.local_listen_addr,
                                "fabric_client: re-adopted live route before register_route without rotating listener"
                            );
                            report.kept += 1;
                            continue;
                        }
                    }
                    ReconcileLiveSnapshot::TransientFailure
                        if inner.is_confirmed_route_spec(desired_req) =>
                    {
                        tracing::debug!(
                            route_id = %route_id,
                            "fabric_client: deferring re-registration of unchanged confirmed route because GET /v1/routes was inconclusive"
                        );
                        report.failed += 1;
                        continue;
                    }
                    ReconcileLiveSnapshot::UnsupportedLegacy
                    | ReconcileLiveSnapshot::TransientFailure => {}
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let skipped = desired_entries.len().saturating_sub(idx);
                tracing::warn!(
                    skipped,
                    "fabric_client: reconcile overall deadline exceeded during route registration; retaining desired specs for heartbeat recovery"
                );
                {
                    let mut tracked = inner.tracked_routes.lock().await;
                    let mut pending = inner.pending_deletes.lock().await;
                    for (rem_id, rem_req) in &desired_entries[idx..] {
                        if let Some(prev) = tracked.get(rem_id)
                            && !route_spec_matches(prev, rem_req)
                        {
                            inner.remove_live_route(rem_id);
                            inner.clear_confirmed_route_spec(rem_id);
                        }
                        pending.remove(rem_id);
                        tracked.insert(rem_id.clone(), rem_req.clone());
                    }
                }
                report.failed += skipped;
                break;
            }
            let rpc_timeout = inner.config.io_timeout.min(remaining);
            let req_bytes = serde_json::to_vec(desired_req)?;

            let rpc_res = match exchange_unix::<RegisterRouteResponse>(
                &inner.config.socket_path,
                rpc_timeout,
                "POST",
                "/v1/routes/register",
                inner.config.auth_token.as_deref(),
                &req_bytes,
            )
            .await
            {
                Ok(resp) => Ok(resp),
                Err(err)
                    if err.needs_re_register() && !inner.shutting_down.load(Ordering::Acquire) =>
                {
                    match inner
                        .register_business_locked_with_deadline(true, Some(deadline))
                        .await
                    {
                        Ok(_) => {
                            if inner.shutting_down.load(Ordering::Acquire) {
                                return Err(FabricClientError::InvalidRequest(
                                    "fabric client is shutting down".into(),
                                ));
                            }
                            let retry_rem = deadline.saturating_duration_since(Instant::now());
                            if retry_rem.is_zero() {
                                Err(FabricClientError::Timeout(RECONCILE_OVERALL_DEADLINE))
                            } else {
                                exchange_unix::<RegisterRouteResponse>(
                                    &inner.config.socket_path,
                                    inner.config.io_timeout.min(retry_rem),
                                    "POST",
                                    "/v1/routes/register",
                                    inner.config.auth_token.as_deref(),
                                    &req_bytes,
                                )
                                .await
                            }
                        }
                        Err(re_err) => Err(re_err),
                    }
                }
                Err(err) => Err(err),
            };

            match rpc_res {
                Ok(resp) => {
                    inner.pending_deletes.lock().await.remove(route_id);
                    inner
                        .tracked_routes
                        .lock()
                        .await
                        .insert(route_id.clone(), desired_req.clone());
                    if inner.shutting_down.load(Ordering::Acquire) {
                        inner.remove_live_route(route_id);
                        inner.tracked_routes.lock().await.remove(route_id);
                        if !matches!(
                            inner.delete_route_request(route_id).await,
                            Ok(_) | Err(FabricClientError::Api { status: 404, .. })
                        ) {
                            inner.pending_deletes.lock().await.insert(route_id.clone());
                        }
                        return Err(FabricClientError::InvalidRequest(
                            "fabric client is shutting down".into(),
                        ));
                    }
                    inner.upsert_live_route(desired_req, &resp);
                    if existing.is_some() {
                        report.updated += 1;
                    } else {
                        report.registered += 1;
                    }
                }
                Err(e) if e.is_generation_conflict() => {
                    // `fabricd` holds a newer authoritative generation for this route: preserve
                    // any live route entry instead of disrupting traffic with a stale revision.
                    tracing::warn!(
                        route_id = %route_id,
                        generation = desired_req.generation,
                        error = %e,
                        "fabric_client: fabricd rejected stale route generation; preserving newer live route"
                    );
                    report.failed += 1;
                }
                Err(e) => {
                    tracing::warn!(
                        route_id = %route_id,
                        target = %desired_req.target_addr,
                        error = %e,
                        "fabric_client: failed to register L4 route during reconcile; continuing"
                    );
                    let is_retryable = matches!(
                        &e,
                        FabricClientError::Timeout(_)
                            | FabricClientError::Io(_)
                            | FabricClientError::Http(_)
                    ) || matches!(
                        &e,
                        FabricClientError::Api { status, .. } if *status >= 500 || *status == 429
                    );
                    if existing
                        .as_ref()
                        .is_some_and(|prev| !route_spec_matches(prev, desired_req))
                    {
                        inner.remove_live_route(route_id);
                        inner.clear_confirmed_route_spec(route_id);
                        // Replace tracked desired spec with the new desired target so a future
                        // replay never resurrects the superseded target spec.
                        inner.pending_deletes.lock().await.remove(route_id);
                        inner
                            .tracked_routes
                            .lock()
                            .await
                            .insert(route_id.clone(), desired_req.clone());
                    } else if existing.is_none() && is_retryable {
                        // Retain retryable failed new specs so heartbeat recovery retries them
                        // and shutdown withdraws them if registration succeeded before response loss.
                        inner.pending_deletes.lock().await.remove(route_id);
                        inner
                            .tracked_routes
                            .lock()
                            .await
                            .insert(route_id.clone(), desired_req.clone());
                    }
                    report.failed += 1;
                }
            }
        }

        Ok(report)
    }

    async fn wait_cancel_rx(cancel_rx: &mut watch::Receiver<bool>) {
        loop {
            if *cancel_rx.borrow() {
                return;
            }
            if cancel_rx.changed().await.is_err() {
                return;
            }
        }
    }

    pub(super) fn spawn_heartbeat_loop_unix(inner: &Arc<FabricClientInner>) {
        if inner.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let mut slot = inner
            .heartbeat_task
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = slot.as_ref()
            && !existing.is_finished()
        {
            return;
        }

        let inner_arc = Arc::clone(inner);
        let mut cancel_rx = inner.cancel_tx.subscribe();
        let handle = tokio::spawn(async move {
            loop {
                if inner_arc.shutting_down.load(Ordering::Acquire) || *cancel_rx.borrow() {
                    break;
                }
                let wait_dur = inner_arc.current_heartbeat_interval().await;
                tokio::select! {
                    biased;
                    _ = wait_cancel_rx(&mut cancel_rx) => break,
                    _ = tokio::time::sleep(wait_dur) => {}
                }
                if inner_arc.shutting_down.load(Ordering::Acquire) || *cancel_rx.borrow() {
                    break;
                }

                // Make heartbeat & lease-loss recovery immediately cancellable so
                // shutdown teardown (`delete_wg_interface` / `shutdown`) is never
                // starved behind a slow recovery holding `op_lock`.
                let hb_res = tokio::select! {
                    biased;
                    _ = wait_cancel_rx(&mut cancel_rx) => break,
                    res = inner_arc.heartbeat_once_inner() => res,
                };
                match hb_res {
                    Ok(_) => {
                        let quota_res = tokio::select! {
                            biased;
                            _ = wait_cancel_rx(&mut cancel_rx) => break,
                            res = inner_arc.fetch_node_quota_status_inner() => res,
                        };
                        if let Err(e) = quota_res {
                            tracing::debug!(
                                error = %e,
                                "fabric_client: periodic quota status refresh failed"
                            );
                        }
                    }
                    Err(e) => {
                        tracing::debug!(
                            error = %e,
                            "fabric_client: lease heartbeat failed; will retry next tick"
                        );
                    }
                }
            }
        });
        *slot = Some(handle);
    }

    /// Cancel and await/abort the background heartbeat loop immediately so any
    /// in-flight recovery releases `op_lock` BEFORE caller teardown RPCs (such
    /// as `DELETE /v1/wg/interfaces/mh-kwg0`) start their own deadline.
    pub(super) async fn stop_heartbeat_unix(inner: &FabricClientInner) {
        inner.cancel_tx.send_replace(true);
        let task = inner
            .heartbeat_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(mut handle) = task
            && tokio::time::timeout(Duration::from_millis(500), &mut handle)
                .await
                .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
    }

    pub(super) async fn shutdown_unix(inner: &FabricClientInner) {
        inner.shutting_down.store(true, Ordering::Release);
        inner.clear_live_routes();
        inner.clear_all_confirmed_route_specs();
        stop_heartbeat_unix(inner).await;

        // Hold `op_lock` across route drain and teardown so no concurrent registration or
        // recovery can register a route after shutdown drains `tracked_routes` + `pending_deletes`.
        let _op = inner.op_lock.lock().await;
        // Clear `live_routes` again under `op_lock` so an in-flight registration that passed its
        // pre-publish `shutting_down` check right before we set the flag can NEVER leave a stale
        // entry cached after teardown!
        inner.clear_live_routes();
        inner.clear_all_confirmed_route_specs();
        let mut route_ids_set: BTreeSet<String> = {
            let mut routes = inner.tracked_routes.lock().await;
            routes.drain().map(|(id, _)| id).collect()
        };
        {
            let mut pending = inner.pending_deletes.lock().await;
            route_ids_set.extend(pending.drain());
        }

        let deadline = Instant::now() + SHUTDOWN_TEARDOWN_DEADLINE;
        if !route_ids_set.is_empty() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let live_check = if remaining.is_zero() {
                LiveRoutesCheck::TransientFailure
            } else {
                inner
                    .fetch_live_routes_and_protected(inner.config.io_timeout.min(remaining))
                    .await
            };
            match live_check {
                LiveRoutesCheck::Checked { protected_ids, .. } => {
                    if !protected_ids.is_empty() {
                        route_ids_set.retain(|id| !protected_ids.contains(id));
                    }
                }
                LiveRoutesCheck::UnsupportedLegacy => {}
                LiveRoutesCheck::TransientFailure => {
                    // Fail closed on shutdown: do not send blind DELETEs when live
                    // ownership/persistence cannot be verified (non-persistent lease
                    // routes will expire automatically on `fabricd`).
                    route_ids_set.clear();
                }
            }
        }
        for route_id in route_ids_set {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                tracing::debug!(
                    route_id = %route_id,
                    "fabric_client: shutdown route teardown deadline reached; stopping best-effort deletes"
                );
                break;
            }
            let rpc_timeout = inner.config.io_timeout.min(remaining);
            match inner
                .delete_route_request_with_timeout(&route_id, rpc_timeout)
                .await
            {
                Ok(_) => {
                    tracing::debug!(route_id = %route_id, "fabric_client: unregistered L4 route on shutdown");
                }
                Err(FabricClientError::Api {
                    status: 404,
                    ref code,
                    ..
                }) if code == "route_not_found" => {}
                Err(e) => {
                    tracing::debug!(
                        route_id = %route_id,
                        error = %e,
                        "fabric_client: best-effort L4 route teardown failed on shutdown"
                    );
                }
            }
        }

        let mut lease = inner.lease.lock().await;
        lease.lease_id = None;
        lease.ttl_secs = 0;
        lease.registered_policy_gen = 0;
    }

    pub(super) async fn set_policy_unix(
        inner: &FabricClientInner,
        new_policy: FabricBusinessPolicy,
    ) {
        let mut guard = inner.policy.write().await;
        if guard.policy != new_policy {
            guard.policy = new_policy;
            guard.policy_gen = guard.policy_gen.wrapping_add(1);
        }
    }

    pub(super) async fn ensure_registered_unix(
        inner: &FabricClientInner,
    ) -> Result<RegisterBusinessResponse, FabricClientError> {
        inner.ensure_registered_inner().await
    }

    pub(super) async fn heartbeat_once_unix(
        inner: &FabricClientInner,
    ) -> Result<HeartbeatResponse, FabricClientError> {
        inner.heartbeat_once_inner().await
    }

    pub(super) async fn fetch_node_quota_status_unix(
        inner: &FabricClientInner,
    ) -> Result<NodeQuotaStatusResponse, FabricClientError> {
        inner.fetch_node_quota_status_inner().await
    }

    pub(super) fn parse_routing_table_response(
        raw: serde_json::Value,
    ) -> Result<Option<FabricCarrierRoutingTable>, FabricClientError> {
        let Some(obj) = raw.as_object() else {
            return Err(FabricClientError::Http(
                "expected JSON object from GET /v1/routing/table".into(),
            ));
        };
        if obj.get("table_configured").and_then(|v| v.as_bool()) == Some(false) {
            return Ok(None);
        }
        if let Some(table_val) = obj.get("table").or_else(|| obj.get("routing_table")) {
            if table_val.is_null() {
                return Ok(None);
            }
            let table: FabricCarrierRoutingTable = serde_json::from_value(table_val.clone())?;
            return Ok(Some(table));
        }
        let has_table_fields = obj.contains_key("local_node_id")
            || obj.contains_key("authorized_neighbors")
            || obj.contains_key("fib")
            || obj.contains_key("enforcement_mode")
            || obj.contains_key("known_backbone_ips")
            || obj.contains_key("local_self_ips")
            || obj.contains_key("local_ips");
        if !has_table_fields {
            return Ok(None);
        }
        let table: FabricCarrierRoutingTable = serde_json::from_value(raw)?;
        Ok(Some(table))
    }

    pub(super) async fn list_routes_unix(
        inner: &FabricClientInner,
    ) -> Result<Vec<ListedFabricRoute>, FabricClientError> {
        inner.list_routes_with_timeout(inner.config.io_timeout).await
    }

    pub(super) async fn get_routing_table_unix(
        inner: &FabricClientInner,
    ) -> Result<Option<FabricCarrierRoutingTable>, FabricClientError> {
        match inner
            .request_empty::<serde_json::Value>("GET", "/v1/routing/table")
            .await
        {
            Ok(val) => parse_routing_table_response(val),
            Err(FabricClientError::Api { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(super) async fn upsert_wg_interface_unix(
        inner: &FabricClientInner,
        interface_id: &str,
        mut req: UpsertWgInterfaceRequest,
    ) -> Result<WgInterfaceStatusResponse, FabricClientError> {
        if !is_valid_resource_id(interface_id) {
            return Err(FabricClientError::InvalidRouteId(interface_id.to_owned()));
        }
        if inner.shutting_down.load(Ordering::Acquire) {
            return Err(FabricClientError::InvalidRequest(
                "fabric client is shutting down".into(),
            ));
        }
        if req.business_id.trim().is_empty() {
            req.business_id = inner.config.business_id.clone();
        }
        let _op = inner.op_lock.lock().await;
        if inner.shutting_down.load(Ordering::Acquire) {
            return Err(FabricClientError::InvalidRequest(
                "fabric client is shutting down".into(),
            ));
        }
        inner.ensure_registered_locked().await?;
        let path = format!("/v1/wg/interfaces/{interface_id}");
        match inner
            .request_json::<_, WgInterfaceStatusResponse>("PUT", &path, &req)
            .await
        {
            Ok(resp) => Ok(resp),
            Err(err) if err.needs_re_register() && !inner.shutting_down.load(Ordering::Acquire) => {
                let _ = inner.register_business_locked(true).await?;
                if inner.shutting_down.load(Ordering::Acquire) {
                    return Err(FabricClientError::InvalidRequest(
                        "fabric client is shutting down".into(),
                    ));
                }
                inner
                    .request_json::<_, WgInterfaceStatusResponse>("PUT", &path, &req)
                    .await
            }
            Err(err) => Err(err),
        }
    }

    pub(super) async fn upsert_wg_peer_unix(
        inner: &FabricClientInner,
        interface_id: &str,
        peer_id: &str,
        mut req: UpsertWgPeerRequest,
    ) -> Result<WgInterfaceStatusResponse, FabricClientError> {
        if !is_valid_resource_id(interface_id) {
            return Err(FabricClientError::InvalidRouteId(interface_id.to_owned()));
        }
        if !is_valid_resource_id(peer_id) {
            return Err(FabricClientError::InvalidRouteId(peer_id.to_owned()));
        }
        if inner.shutting_down.load(Ordering::Acquire) {
            return Err(FabricClientError::InvalidRequest(
                "fabric client is shutting down".into(),
            ));
        }
        if req.business_id.trim().is_empty() {
            req.business_id = inner.config.business_id.clone();
        }
        let _op = inner.op_lock.lock().await;
        if inner.shutting_down.load(Ordering::Acquire) {
            return Err(FabricClientError::InvalidRequest(
                "fabric client is shutting down".into(),
            ));
        }
        inner.ensure_registered_locked().await?;
        let path = format!("/v1/wg/interfaces/{interface_id}/peers/{peer_id}");
        match inner
            .request_json::<_, WgInterfaceStatusResponse>("PUT", &path, &req)
            .await
        {
            Ok(resp) => Ok(resp),
            Err(err) if err.needs_re_register() && !inner.shutting_down.load(Ordering::Acquire) => {
                let _ = inner.register_business_locked(true).await?;
                if inner.shutting_down.load(Ordering::Acquire) {
                    return Err(FabricClientError::InvalidRequest(
                        "fabric client is shutting down".into(),
                    ));
                }
                inner
                    .request_json::<_, WgInterfaceStatusResponse>("PUT", &path, &req)
                    .await
            }
            Err(err) => Err(err),
        }
    }

    pub(super) async fn delete_wg_peer_unix(
        inner: &FabricClientInner,
        interface_id: &str,
        peer_id: &str,
    ) -> Result<DeleteResourceResponse, FabricClientError> {
        if !is_valid_resource_id(interface_id) {
            return Err(FabricClientError::InvalidRouteId(interface_id.to_owned()));
        }
        if !is_valid_resource_id(peer_id) {
            return Err(FabricClientError::InvalidRouteId(peer_id.to_owned()));
        }
        let _op = inner.op_lock.lock().await;
        let path = format!("/v1/wg/interfaces/{interface_id}/peers/{peer_id}");
        inner.request_empty("DELETE", &path).await
    }

    pub(super) async fn delete_wg_interface_unix(
        inner: &FabricClientInner,
        interface_id: &str,
    ) -> Result<DeleteResourceResponse, FabricClientError> {
        if !is_valid_resource_id(interface_id) {
            return Err(FabricClientError::InvalidRouteId(interface_id.to_owned()));
        }
        let _op = inner.op_lock.lock().await;
        let path = format!("/v1/wg/interfaces/{interface_id}");
        inner.request_empty("DELETE", &path).await
    }

    pub(super) async fn get_wg_interface_stats_unix(
        inner: &FabricClientInner,
        interface_id: &str,
    ) -> Result<WgInterfaceStatusResponse, FabricClientError> {
        if !is_valid_resource_id(interface_id) {
            return Err(FabricClientError::InvalidRouteId(interface_id.to_owned()));
        }
        let path = format!("/v1/wg/interfaces/{interface_id}/stats");
        inner.request_empty("GET", &path).await
    }

    pub(super) fn socket_path_unix(inner: &FabricClientInner) -> &std::path::Path {
        &inner.config.socket_path
    }

    pub(super) async fn trunk_capabilities_unix(
        inner: &FabricClientInner,
    ) -> Result<TrunkCapabilityResponse, FabricClientError> {
        inner.request_empty("GET", "/v1/trunk/capabilities").await
    }

    pub(super) async fn trunk_status_unix(
        inner: &FabricClientInner,
    ) -> Result<TrunkStatusResponse, FabricClientError> {
        inner.request_empty("GET", "/v1/trunk/status").await
    }

    pub(super) async fn register_trunk_service_unix(
        inner: &FabricClientInner,
        mut req: RegisterTrunkServiceRequest,
    ) -> Result<RegisterTrunkServiceResponse, FabricClientError> {
        if inner.shutting_down.load(Ordering::Acquire) {
            return Err(FabricClientError::InvalidRequest(
                "fabric client is shutting down".into(),
            ));
        }
        if req.business_id.trim().is_empty() {
            req.business_id = inner.config.business_id.clone();
        }
        if let Err(msg) = req.validate() {
            return Err(FabricClientError::InvalidRequest(msg));
        }
        let _op = inner.op_lock.lock().await;
        if inner.shutting_down.load(Ordering::Acquire) {
            return Err(FabricClientError::InvalidRequest(
                "fabric client is shutting down".into(),
            ));
        }
        inner.ensure_registered_locked().await?;
        match inner
            .request_json::<_, RegisterTrunkServiceResponse>(
                "POST",
                "/v1/trunk/services/register",
                &req,
            )
            .await
        {
            Ok(resp) => Ok(resp),
            Err(err)
                if req.business_id == inner.config.business_id
                    && err.needs_trunk_re_register(&req.business_id)
                    && !inner.shutting_down.load(Ordering::Acquire) =>
            {
                let _ = inner.register_business_locked(true).await?;
                inner
                    .request_json::<_, RegisterTrunkServiceResponse>(
                        "POST",
                        "/v1/trunk/services/register",
                        &req,
                    )
                    .await
            }
            Err(err) => Err(err),
        }
    }

    pub(super) async fn heartbeat_trunk_service_unix(
        inner: &FabricClientInner,
        mut req: TrunkServiceHeartbeatRequest,
    ) -> Result<TrunkServiceHeartbeatResponse, FabricClientError> {
        if inner.shutting_down.load(Ordering::Acquire) {
            return Err(FabricClientError::InvalidRequest(
                "fabric client is shutting down".into(),
            ));
        }
        if req.business_id.trim().is_empty() {
            req.business_id = inner.config.business_id.clone();
        }
        if let Err(msg) = req.validate() {
            return Err(FabricClientError::InvalidRequest(msg));
        }
        inner
            .request_trunk(
                "/v1/trunk/services/heartbeat",
                &req.business_id,
                &req,
                inner.config.io_timeout,
            )
            .await
    }

    pub(super) async fn plan_trunk_unix(
        inner: &FabricClientInner,
        mut req: PlanTrunkRequest,
    ) -> Result<PlanTrunkResponse, FabricClientError> {
        if inner.shutting_down.load(Ordering::Acquire) {
            return Err(FabricClientError::InvalidRequest(
                "fabric client is shutting down".into(),
            ));
        }
        if req.business_id.trim().is_empty() {
            req.business_id = inner.config.business_id.clone();
        }
        if let Err(msg) = req.validate() {
            return Err(FabricClientError::InvalidRequest(msg));
        }
        inner
            .request_trunk(
                "/v1/trunk/plan",
                &req.business_id,
                &req,
                inner.config.io_timeout,
            )
            .await
    }

    pub(super) async fn dial_trunk_unix(
        inner: &FabricClientInner,
        mut req: DialTrunkRequest,
        timeout: Duration,
    ) -> Result<DialTrunkResponse, FabricClientError> {
        if inner.shutting_down.load(Ordering::Acquire) {
            return Err(FabricClientError::InvalidRequest(
                "fabric client is shutting down".into(),
            ));
        }
        if req.business_id.trim().is_empty() {
            req.business_id = inner.config.business_id.clone();
        }
        if let Err(msg) = req.validate() {
            return Err(FabricClientError::InvalidRequest(msg));
        }
        inner
            .request_trunk("/v1/trunk/dial", &req.business_id, &req, timeout)
            .await
    }

    pub(super) async fn accept_trunk_unix(
        inner: &FabricClientInner,
        mut req: AcceptTrunkRequest,
    ) -> Result<AcceptTrunkResponse, FabricClientError> {
        if inner.shutting_down.load(Ordering::Acquire) {
            return Err(FabricClientError::InvalidRequest(
                "fabric client is shutting down".into(),
            ));
        }
        if req.business_id.trim().is_empty() {
            req.business_id = inner.config.business_id.clone();
        }
        if let Err(msg) = req.validate() {
            return Err(FabricClientError::InvalidRequest(msg));
        }
        let rpc_timeout = Duration::from_millis(req.wait_timeout_ms.saturating_add(3_000))
            .max(inner.config.io_timeout);
        inner
            .request_trunk("/v1/trunk/accept", &req.business_id, &req, rpc_timeout)
            .await
    }

    pub(super) async fn delete_trunk_flow_unix(
        inner: &FabricClientInner,
        flow_id: &str,
    ) -> Result<DeleteResourceResponse, FabricClientError> {
        if !is_valid_resource_id(flow_id) {
            return Err(FabricClientError::InvalidRouteId(flow_id.to_owned()));
        }
        // Never block revocation behind `op_lock`.
        let path = format!("/v1/trunk/flows/{flow_id}");
        inner.request_empty("DELETE", &path).await
    }

    pub(super) async fn bind_ingress_endpoint_unix(
        inner: &FabricClientInner,
        req: BindIngressEndpointRequest,
    ) -> Result<IngressEndpointStatus, FabricClientError> {
        if inner.shutting_down.load(Ordering::Acquire) {
            return Err(FabricClientError::InvalidRequest(
                "fabric client is shutting down".into(),
            ));
        }
        if let Err(msg) = req.validate() {
            return Err(FabricClientError::InvalidRequest(msg));
        }
        let _op = inner.op_lock.lock().await;
        if inner.shutting_down.load(Ordering::Acquire) {
            return Err(FabricClientError::InvalidRequest(
                "fabric client is shutting down".into(),
            ));
        }
        inner.ensure_registered_locked().await?;
        match inner
            .request_json::<_, IngressEndpointStatus>("POST", "/v1/fabric/endpoints", &req)
            .await
        {
            Ok(resp) => Ok(resp),
            Err(err)
                if err.needs_re_register() && !inner.shutting_down.load(Ordering::Acquire) =>
            {
                let _ = inner.register_business_locked(true).await?;
                if inner.shutting_down.load(Ordering::Acquire) {
                    return Err(FabricClientError::InvalidRequest(
                        "fabric client is shutting down".into(),
                    ));
                }
                inner
                    .request_json::<_, IngressEndpointStatus>("POST", "/v1/fabric/endpoints", &req)
                    .await
            }
            Err(err) => Err(err),
        }
    }

    pub(super) async fn delete_ingress_endpoint_unix(
        inner: &FabricClientInner,
        endpoint_id: &str,
    ) -> Result<DeleteResourceResponse, FabricClientError> {
        if !is_valid_resource_id(endpoint_id) {
            return Err(FabricClientError::InvalidRouteId(endpoint_id.to_owned()));
        }
        let _op = inner.op_lock.lock().await;
        let path = format!("/v1/fabric/endpoints/{endpoint_id}");
        inner.request_empty("DELETE", &path).await
    }

    pub(super) async fn list_reachable_exits_unix(
        inner: &FabricClientInner,
    ) -> Result<Vec<ReachableExitSummary>, FabricClientError> {
        let resp: ListReachableExitsResponse =
            inner.request_empty("GET", "/v1/fabric/exits").await?;
        Ok(resp.exits)
    }

    pub(super) async fn attach_uds_trunk_stream_unix(
        socket_path: &std::path::Path,
        attach_ticket: &str,
        timeout: Duration,
    ) -> Result<UnixStream, FabricClientError> {
        if attach_ticket.is_empty()
            || attach_ticket.len() > 128
            || !attach_ticket
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
        {
            return Err(FabricClientError::InvalidRequest(
                "invalid trunk attach_ticket".into(),
            ));
        }
        let deadline = Instant::now() + timeout;
        let mut stream = tokio::time::timeout(timeout, UnixStream::connect(socket_path))
            .await
            .map_err(|_| FabricClientError::Timeout(timeout))??;

        let line = format!("HFT1-ATTACH {attach_ticket}\n");
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(FabricClientError::Timeout(timeout));
        }
        tokio::time::timeout(rem, async {
            stream.write_all(line.as_bytes()).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| FabricClientError::Timeout(timeout))??;

        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(FabricClientError::Timeout(timeout));
        }
        let mut ack = [0u8; 3];
        tokio::time::timeout(rem, stream.read_exact(&mut ack))
            .await
            .map_err(|_| FabricClientError::Timeout(timeout))??;

        if &ack != b"OK\n" {
            let mut extra = vec![0u8; 128];
            let extra_len = tokio::time::timeout(Duration::from_millis(50), stream.read(&mut extra))
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or(0);
            let mut msg = Vec::with_capacity(3 + extra_len);
            msg.extend_from_slice(&ack);
            msg.extend_from_slice(&extra[..extra_len]);
            let detail = String::from_utf8_lossy(&msg).trim().to_owned();
            return Err(FabricClientError::Http(format!(
                "trunk-data.sock rejected HFT1-ATTACH: {detail}"
            )));
        }
        Ok(stream)
    }

    pub(super) fn health_unix(inner: &FabricClientInner) -> &HealthResponse {
        &inner.health
    }

    pub(super) fn business_id_unix(inner: &FabricClientInner) -> &str {
        &inner.config.business_id
    }

    pub(super) fn is_hard_exhausted_unix(inner: &FabricClientInner) -> bool {
        inner.hard_exhausted.load(Ordering::Acquire)
    }

    pub(super) fn last_quota_status_unix(
        inner: &FabricClientInner,
    ) -> Option<NodeQuotaStatusResponse> {
        inner
            .last_quota_status
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(super) fn set_quota_sync_hook_unix(
        inner: &FabricClientInner,
        hook: Option<QuotaSyncHook>,
    ) {
        let mut slot = inner
            .quota_sync_hook
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *slot = hook;
    }

    pub(super) async fn tracked_route_ids_unix(inner: &FabricClientInner) -> Vec<String> {
        let mut ids: BTreeSet<String> = inner
            .tracked_routes
            .lock()
            .await
            .keys()
            .cloned()
            .collect();
        ids.extend(inner.pending_deletes.lock().await.iter().cloned());
        ids.into_iter().collect()
    }

    pub(super) fn lookup_local_listen_addr_unix(
        inner: &FabricClientInner,
        target_addr: SocketAddr,
    ) -> Option<SocketAddr> {
        if inner.shutting_down.load(Ordering::Acquire) {
            return None;
        }
        inner
            .live_routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .lookup_tcp_by_target(target_addr)
            .map(|r| r.local_listen_addr)
    }

    pub(super) fn lookup_tcp_route_by_target_unix(
        inner: &FabricClientInner,
        target_addr: SocketAddr,
    ) -> Option<ActiveFabricRoute> {
        if inner.shutting_down.load(Ordering::Acquire) {
            return None;
        }
        inner
            .live_routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .lookup_tcp_by_target(target_addr)
    }

    pub(super) fn lookup_managed_tcp_route_by_target_unix(
        inner: &FabricClientInner,
        prefixes: &[&str],
        target_addr: SocketAddr,
    ) -> Option<ActiveFabricRoute> {
        if inner.shutting_down.load(Ordering::Acquire) {
            return None;
        }
        inner
            .live_routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .lookup_tcp_by_target_with_prefixes(target_addr, Some(prefixes))
    }

    pub(super) fn lookup_udp_route_by_target_unix(
        inner: &FabricClientInner,
        target_addr: &str,
    ) -> Option<ActiveFabricRoute> {
        if inner.shutting_down.load(Ordering::Acquire) {
            return None;
        }
        inner
            .live_routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .lookup_udp_by_target(target_addr)
    }

    pub(super) fn lookup_managed_udp_route_by_target_unix(
        inner: &FabricClientInner,
        prefixes: &[&str],
        target_addr: &str,
    ) -> Option<ActiveFabricRoute> {
        if inner.shutting_down.load(Ordering::Acquire) {
            return None;
        }
        inner
            .live_routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .lookup_udp_by_target_with_prefixes(target_addr, Some(prefixes))
    }

    pub(super) fn lookup_active_route_unix(
        inner: &FabricClientInner,
        route_id: &str,
    ) -> Option<ActiveFabricRoute> {
        if inner.shutting_down.load(Ordering::Acquire) {
            return None;
        }
        inner
            .live_routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(route_id)
    }

    pub(super) fn active_routes_unix(inner: &FabricClientInner) -> Vec<ActiveFabricRoute> {
        if inner.shutting_down.load(Ordering::Acquire) {
            return Vec::new();
        }
        inner
            .live_routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot()
    }

    pub(super) fn invalidate_live_route_addr_unix(
        inner: &FabricClientInner,
        route_id: &str,
        failed_addr: SocketAddr,
    ) -> bool {
        let (invalidated, avail_gen) = {
            let mut table = inner.live_routes.write().unwrap_or_else(|e| e.into_inner());
            let inv = table.invalidate_if_addr_matches(route_id, failed_addr);
            (inv, table.availability_gen)
        };
        if invalidated {
            let _ = inner.route_event_tx.send(avail_gen);
        }
        invalidated
    }

    pub(super) fn managed_udp_route_availability_gen_unix(
        inner: &FabricClientInner,
        prefixes: &[&str],
        target_addr: &str,
    ) -> Option<u64> {
        if inner.shutting_down.load(Ordering::Acquire) {
            return None;
        }
        inner
            .live_routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .lookup_udp_availability_gen_with_prefixes(target_addr, Some(prefixes))
    }

    pub(super) fn subscribe_route_events_unix(
        inner: &FabricClientInner,
    ) -> watch::Receiver<u64> {
        inner.route_event_tx.subscribe()
    }

    struct RecoveryInFlightGuard {
        inner: Arc<FabricClientInner>,
    }

    impl Drop for RecoveryInFlightGuard {
        fn drop(&mut self) {
            let mut st = self
                .inner
                .recovery_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.in_flight = false;
        }
    }

    pub(super) fn trigger_background_recovery_unix(inner: &Arc<FabricClientInner>) {
        if inner.shutting_down.load(Ordering::Acquire) {
            return;
        }
        {
            let mut st = inner
                .recovery_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if st.in_flight {
                return;
            }
            if st
                .last_attempt
                .is_some_and(|t| t.elapsed() < RECOVERY_COOLDOWN)
            {
                return;
            }
            st.in_flight = true;
            st.last_attempt = Some(Instant::now());
        }
        let inner_arc = Arc::clone(inner);
        let mut cancel_rx = inner.cancel_tx.subscribe();
        tokio::spawn(async move {
            let _guard = RecoveryInFlightGuard {
                inner: Arc::clone(&inner_arc),
            };
            if inner_arc.shutting_down.load(Ordering::Acquire) || *cancel_rx.borrow() {
                return;
            }
            tokio::select! {
                biased;
                _ = cancel_rx.changed() => {}
                res = inner_arc.heartbeat_once_inner() => {
                    if let Err(e) = res {
                        tracing::debug!(
                            error = %e,
                            "fabric_client: data-plane triggered background recovery failed"
                        );
                    }
                }
            }
        });
    }
}

// ============================================================================
// Public cross-platform `FabricClientHandle`
// ============================================================================

/// Async handle to a live local HarborFabric (`fabricd`) Unix-socket control-plane session.
///
/// Cheaply `Clone`-able (`Arc`-backed). On non-Unix targets (`#[cfg(not(unix))]`), compiles as
/// a zero-warning inert stub whose [`Self::detect_and_connect`] always returns `None`.
#[derive(Clone)]
pub struct FabricClientHandle {
    #[cfg(unix)]
    inner: Arc<unix_impl::FabricClientInner>,
    #[cfg(not(unix))]
    _never: std::convert::Infallible,
}

impl fmt::Debug for FabricClientHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(unix)]
        {
            f.debug_struct("FabricClientHandle")
                .field("business_id", &unix_impl::business_id_unix(&self.inner))
                .field("node_id", &unix_impl::health_unix(&self.inner).node_id)
                .field(
                    "hard_exhausted",
                    &unix_impl::is_hard_exhausted_unix(&self.inner),
                )
                .finish()
        }
        #[cfg(not(unix))]
        {
            match self._never {}
        }
    }
}

#[cfg(unix)]
impl FabricClientHandle {
    /// Detect a running local `fabricd` using environment configuration (`MESHHARBOR_FABRIC_*`)
    /// and probe `GET /v1/health`. Returns `None` cleanly whenever disabled, absent, or unreachable.
    pub async fn detect_and_connect() -> Option<Self> {
        let cfg = FabricClientConfig::from_env();
        #[cfg(not(target_os = "linux"))]
        if cfg.socket_path == std::path::Path::new(DEFAULT_SOCKET_PATH) {
            return None;
        }
        Self::detect_and_connect_with_config(cfg).await
    }

    /// Detect and connect using an explicit [`FabricClientConfig`] (no global env dependency).
    pub async fn detect_and_connect_with_config(config: FabricClientConfig) -> Option<Self> {
        unix_impl::detect_and_connect_unix(config)
            .await
            .map(|inner| Self { inner })
    }

    /// Cached `GET /v1/health` snapshot obtained during initial connection.
    pub fn health(&self) -> &HealthResponse {
        unix_impl::health_unix(&self.inner)
    }

    /// Registered business ID (default `"meshharbord"`).
    pub fn business_id(&self) -> &str {
        unix_impl::business_id_unix(&self.inner)
    }

    /// Update the L4 reachability policy (`allowed_targets`, `allowed_peers`, `eligible_links`)
    /// sent on the next [`Self::ensure_registered`] or lease recovery.
    pub async fn set_policy(&self, policy: FabricBusinessPolicy) {
        unix_impl::set_policy_unix(&self.inner, policy).await;
    }

    /// Register business `"meshharbord"` with `fabricd` (`POST /v1/businesses/register`) if not
    /// yet registered or if the declared reachability policy has changed.
    pub async fn ensure_registered(&self) -> Result<RegisterBusinessResponse, FabricClientError> {
        unix_impl::ensure_registered_unix(&self.inner).await
    }

    /// Send a single lease keepalive (`POST /v1/businesses/heartbeat`), automatically
    /// re-registering the business and replaying tracked L4 routes if `fabricd` restarted.
    pub async fn heartbeat_once(&self) -> Result<HeartbeatResponse, FabricClientError> {
        unix_impl::heartbeat_once_unix(&self.inner).await
    }

    /// Spawn the background lease heartbeat & quota-sync loop (`ttl_secs / 3`).
    ///
    /// Idempotent: calling when a loop is already running is a no-op. Cancelled cleanly by
    /// [`Self::shutdown`].
    pub fn spawn_heartbeat_loop(&self) {
        unix_impl::spawn_heartbeat_loop_unix(&self.inner);
    }

    /// Cancel and drain the background heartbeat loop immediately so any
    /// in-flight recovery releases `op_lock` before teardown RPCs run.
    pub async fn stop_heartbeat(&self) {
        unix_impl::stop_heartbeat_unix(&self.inner).await;
    }

    /// Register a full declarative L4 route (`POST /v1/routes/register`).
    pub async fn register_route(
        &self,
        req: RegisterRouteRequest,
    ) -> Result<RegisterRouteResponse, FabricClientError> {
        unix_impl::register_route_unix(&self.inner, req).await
    }

    /// Register a TCP L4 forwarding route with explicit link directionality and network scope.
    pub async fn register_tcp_route(
        &self,
        route_id: impl Into<String>,
        target_node_id: impl Into<String>,
        target_addr: impl Into<String>,
        bind_local: Option<SocketAddr>,
        link_direction: LinkDirection,
        network_scope: NetworkScope,
    ) -> Result<RegisterRouteResponse, FabricClientError> {
        let mut req = RegisterRouteRequest::tcp(
            self.business_id(),
            route_id,
            target_node_id,
            target_addr,
        );
        req.bind_local = bind_local;
        req.link_direction = link_direction;
        req.network_scope = network_scope;
        self.register_route(req).await
    }

    /// Register a UDP L4 forwarding route with explicit link directionality and network scope.
    pub async fn register_udp_route(
        &self,
        route_id: impl Into<String>,
        target_node_id: impl Into<String>,
        target_addr: impl Into<String>,
        bind_local: Option<SocketAddr>,
        link_direction: LinkDirection,
        network_scope: NetworkScope,
    ) -> Result<RegisterRouteResponse, FabricClientError> {
        let mut req = RegisterRouteRequest::udp(
            self.business_id(),
            route_id,
            target_node_id,
            target_addr,
        );
        req.bind_local = bind_local;
        req.link_direction = link_direction;
        req.network_scope = network_scope;
        self.register_route(req).await
    }

    /// List active routes registered in `fabricd` (`GET /v1/routes`).
    pub async fn list_routes(&self) -> Result<Vec<ListedFabricRoute>, FabricClientError> {
        unix_impl::list_routes_unix(&self.inner).await
    }

    /// Tear down a registered L4 forwarding route (`DELETE /v1/routes/{route_id}`).
    pub async fn unregister_route(
        &self,
        route_id: &str,
    ) -> Result<UnregisterRouteResponse, FabricClientError> {
        unix_impl::unregister_route_unix(&self.inner, route_id).await
    }

    /// Query the VPS-wide single-source-of-truth carrier quota ledger (`GET /v1/status`),
    /// updating cached `hard_exhausted` awareness and invoking any registered quota-sync hook.
    pub async fn fetch_node_quota_status(
        &self,
    ) -> Result<NodeQuotaStatusResponse, FabricClientError> {
        unix_impl::fetch_node_quota_status_unix(&self.inner).await
    }

    /// Fetch the local `fabricd` Carrier Backbone routing table (`GET /v1/routing/table`).
    ///
    /// Returns `Ok(None)` cleanly on HTTP `404` (older `fabricd` without carrier routing) or
    /// when `table_configured == false`, ensuring zero regressions on non-carrier hosts.
    pub async fn get_routing_table(
        &self,
    ) -> Result<Option<FabricCarrierRoutingTable>, FabricClientError> {
        unix_impl::get_routing_table_unix(&self.inner).await
    }

    /// Create or update a `fabricd`-managed Linux kernel WireGuard interface
    /// (`PUT /v1/wg/interfaces/{interface_id}`).
    pub async fn upsert_wg_interface(
        &self,
        interface_id: &str,
        req: UpsertWgInterfaceRequest,
    ) -> Result<WgInterfaceStatusResponse, FabricClientError> {
        unix_impl::upsert_wg_interface_unix(&self.inner, interface_id, req).await
    }

    /// Create or update a peer on a `fabricd`-managed kernel WireGuard interface
    /// (`PUT /v1/wg/interfaces/{interface_id}/peers/{peer_id}`).
    pub async fn upsert_wg_peer(
        &self,
        interface_id: &str,
        peer_id: &str,
        req: UpsertWgPeerRequest,
    ) -> Result<WgInterfaceStatusResponse, FabricClientError> {
        unix_impl::upsert_wg_peer_unix(&self.inner, interface_id, peer_id, req).await
    }

    /// Remove a peer from a `fabricd`-managed kernel WireGuard interface
    /// (`DELETE /v1/wg/interfaces/{interface_id}/peers/{peer_id}`).
    pub async fn delete_wg_peer(
        &self,
        interface_id: &str,
        peer_id: &str,
    ) -> Result<DeleteResourceResponse, FabricClientError> {
        unix_impl::delete_wg_peer_unix(&self.inner, interface_id, peer_id).await
    }

    /// Tear down a `fabricd`-managed kernel WireGuard interface
    /// (`DELETE /v1/wg/interfaces/{interface_id}`).
    pub async fn delete_wg_interface(
        &self,
        interface_id: &str,
    ) -> Result<DeleteResourceResponse, FabricClientError> {
        unix_impl::delete_wg_interface_unix(&self.inner, interface_id).await
    }

    /// Query live status, route installation state, and peer handshake/byte counters
    /// for a `fabricd`-managed kernel WireGuard interface
    /// (`GET /v1/wg/interfaces/{interface_id}/stats`).
    pub async fn get_wg_interface_stats(
        &self,
        interface_id: &str,
    ) -> Result<WgInterfaceStatusResponse, FabricClientError> {
        unix_impl::get_wg_interface_stats_unix(&self.inner, interface_id).await
    }

    /// Configured local `fabricd` Unix Domain Socket path.
    pub fn socket_path(&self) -> &std::path::Path {
        unix_impl::socket_path_unix(&self.inner)
    }

    /// Validate a `fabricd`-supplied trunk `attach_endpoint` URI against approved local directories.
    pub fn validate_trunk_attach_endpoint(
        &self,
        attach_endpoint: &str,
    ) -> Result<PathBuf, FabricClientError> {
        validate_trunk_attach_endpoint(attach_endpoint, self.socket_path())
    }

    /// Query `fabricd` split-TCP trunk hardware/policy capabilities (`GET /v1/trunk/capabilities`).
    pub async fn trunk_capabilities(&self) -> Result<TrunkCapabilityResponse, FabricClientError> {
        unix_impl::trunk_capabilities_unix(&self.inner).await
    }

    /// Query live trunk subsystem status (`GET /v1/trunk/status`).
    pub async fn trunk_status(&self) -> Result<TrunkStatusResponse, FabricClientError> {
        unix_impl::trunk_status_unix(&self.inner).await
    }

    /// Register a terminal-local trunk service (`POST /v1/trunk/services/register`).
    pub async fn register_trunk_service(
        &self,
        req: RegisterTrunkServiceRequest,
    ) -> Result<RegisterTrunkServiceResponse, FabricClientError> {
        unix_impl::register_trunk_service_unix(&self.inner, req).await
    }

    /// Renew a registered terminal-local trunk service lease (`POST /v1/trunk/services/heartbeat`).
    pub async fn heartbeat_trunk_service(
        &self,
        req: TrunkServiceHeartbeatRequest,
    ) -> Result<TrunkServiceHeartbeatResponse, FabricClientError> {
        unix_impl::heartbeat_trunk_service_unix(&self.inner, req).await
    }

    /// Plan an authorized split-TCP trunk path & cipher (`POST /v1/trunk/plan`).
    pub async fn plan_trunk(
        &self,
        req: PlanTrunkRequest,
    ) -> Result<PlanTrunkResponse, FabricClientError> {
        unix_impl::plan_trunk_unix(&self.inner, req).await
    }

    /// Dial a single split-TCP trunk lane (`POST /v1/trunk/dial`).
    pub async fn dial_trunk(
        &self,
        req: DialTrunkRequest,
    ) -> Result<DialTrunkResponse, FabricClientError> {
        self.dial_trunk_with_timeout(req, Duration::from_secs(8))
            .await
    }

    /// Dial a single split-TCP trunk lane with an explicit RPC timeout.
    pub async fn dial_trunk_with_timeout(
        &self,
        req: DialTrunkRequest,
        timeout: Duration,
    ) -> Result<DialTrunkResponse, FabricClientError> {
        unix_impl::dial_trunk_unix(&self.inner, req, timeout).await
    }

    /// Claim an incoming terminal trunk flow (`POST /v1/trunk/accept`).
    pub async fn accept_trunk(
        &self,
        req: AcceptTrunkRequest,
    ) -> Result<AcceptTrunkResponse, FabricClientError> {
        unix_impl::accept_trunk_unix(&self.inner, req).await
    }

    /// Immediately cancel and tear down an active trunk flow (`DELETE /v1/trunk/flows/{flow_id}`).
    pub async fn delete_trunk_flow(
        &self,
        flow_id: &str,
    ) -> Result<DeleteResourceResponse, FabricClientError> {
        unix_impl::delete_trunk_flow_unix(&self.inner, flow_id).await
    }

    /// Bind or atomically update a stable, routing-opaque logical ingress endpoint
    /// (`POST /v1/fabric/endpoints`). NEVER sends `pin_hops`, `eligible_links`, or
    /// `operator_override`.
    pub async fn bind_ingress_endpoint(
        &self,
        endpoint_id: impl Into<String>,
        listen_addr: SocketAddr,
        protocol: L4Protocol,
        egress_node_id: impl Into<String>,
        service_tag: impl Into<String>,
        traffic_class: TrafficClass,
    ) -> Result<IngressEndpointStatus, FabricClientError> {
        let req = BindIngressEndpointRequest {
            endpoint_id: endpoint_id.into(),
            tenant_id: None,
            listen_addr,
            protocol,
            egress_node_id: egress_node_id.into(),
            service_tag: service_tag.into(),
            traffic_class,
        };
        unix_impl::bind_ingress_endpoint_unix(&self.inner, req).await
    }

    /// Remove a previously bound logical ingress endpoint (`DELETE /v1/fabric/endpoints/{endpoint_id}`).
    pub async fn delete_ingress_endpoint(
        &self,
        endpoint_id: &str,
    ) -> Result<DeleteResourceResponse, FabricClientError> {
        unix_impl::delete_ingress_endpoint_unix(&self.inner, endpoint_id).await
    }

    /// List reachable logical exit nodes (`GET /v1/fabric/exits`) without exposing
    /// physical intermediate hops or carrier addresses.
    pub async fn list_reachable_exits(
        &self,
    ) -> Result<Vec<ReachableExitSummary>, FabricClientError> {
        unix_impl::list_reachable_exits_unix(&self.inner).await
    }

    /// Attach a local Unix Domain Socket data stream on `trunk-data.sock` using the exact
    /// HarborFabric `HFT1-ATTACH <ticket>\n` -> `OK\n` handshake.
    pub async fn attach_uds_trunk_stream(
        socket_path: &std::path::Path,
        attach_ticket: &str,
        timeout: Duration,
    ) -> Result<tokio::net::UnixStream, FabricClientError> {
        unix_impl::attach_uds_trunk_stream_unix(socket_path, attach_ticket, timeout).await
    }

    /// Fast lock-free check of the latest observed `fabricd` `hard_exhausted` circuit breaker state.
    pub fn is_hard_exhausted(&self) -> bool {
        unix_impl::is_hard_exhausted_unix(&self.inner)
    }

    /// Most recent `GET /v1/status` snapshot fetched from `fabricd`, if any.
    pub fn last_quota_status(&self) -> Option<NodeQuotaStatusResponse> {
        unix_impl::last_quota_status_unix(&self.inner)
    }

    /// Attach or clear a callback invoked whenever `fetch_node_quota_status` or the heartbeat
    /// loop receives a fresh [`NodeQuotaStatusResponse`].
    pub fn set_quota_sync_hook(&self, hook: Option<QuotaSyncHook>) {
        unix_impl::set_quota_sync_hook_unix(&self.inner, hook);
    }

    /// List currently tracked route IDs owned by this handle.
    pub async fn tracked_route_ids(&self) -> Vec<String> {
        unix_impl::tracked_route_ids_unix(&self.inner).await
    }

    /// Reconcile all tracked routes owned by this handle to match `desired` declaratively.
    ///
    /// Unchanged live routes are kept with zero RPCs; removed routes are unregistered; new or
    /// changed routes are registered. Individual per-route errors are logged and tallied in
    /// [`ReconcileReport::failed`] without disturbing other routes.
    pub async fn reconcile_routes(
        &self,
        desired: Vec<RegisterRouteRequest>,
    ) -> Result<ReconcileReport, FabricClientError> {
        unix_impl::reconcile_routes_unix(&self.inner, None, desired).await
    }

    /// Reconcile tracked routes matching any prefix in `managed_prefixes` to match `desired`,
    /// leaving explicitly registered routes outside those prefixes untouched.
    pub async fn reconcile_managed_routes(
        &self,
        managed_prefixes: &[&str],
        desired: Vec<RegisterRouteRequest>,
    ) -> Result<ReconcileReport, FabricClientError> {
        unix_impl::reconcile_routes_unix(&self.inner, Some(managed_prefixes), desired).await
    }

    /// Fast hot-path lookup of the live `fabricd` loopback listener address (`127.0.0.1:<port>`)
    /// forwarding TCP traffic to `target_addr`.
    pub fn lookup_local_listen_addr(&self, target_addr: SocketAddr) -> Option<SocketAddr> {
        unix_impl::lookup_local_listen_addr_unix(&self.inner, target_addr)
    }

    /// Fast hot-path lookup of the live TCP [`ActiveFabricRoute`] forwarding to `target_addr`.
    pub fn lookup_tcp_route_by_target(&self, target_addr: SocketAddr) -> Option<ActiveFabricRoute> {
        unix_impl::lookup_tcp_route_by_target_unix(&self.inner, target_addr)
    }

    /// Fast hot-path lookup of a live TCP [`ActiveFabricRoute`] for `target_addr` restricted to
    /// managed route ID prefixes (preventing unrelated manual routes from hijacking transit dials).
    pub fn lookup_managed_tcp_route_by_target(
        &self,
        prefixes: &[&str],
        target_addr: SocketAddr,
    ) -> Option<ActiveFabricRoute> {
        unix_impl::lookup_managed_tcp_route_by_target_unix(&self.inner, prefixes, target_addr)
    }

    /// Fast hot-path lookup of the live UDP [`ActiveFabricRoute`] forwarding to `target_addr`.
    pub fn lookup_udp_route_by_target(&self, target_addr: &str) -> Option<ActiveFabricRoute> {
        unix_impl::lookup_udp_route_by_target_unix(&self.inner, target_addr)
    }

    /// Fast hot-path lookup of a live UDP [`ActiveFabricRoute`] for `target_addr` restricted to
    /// managed route ID prefixes.
    pub fn lookup_managed_udp_route_by_target(
        &self,
        prefixes: &[&str],
        target_addr: &str,
    ) -> Option<ActiveFabricRoute> {
        unix_impl::lookup_managed_udp_route_by_target_unix(&self.inner, prefixes, target_addr)
    }

    /// Fast hot-path lookup of a live [`ActiveFabricRoute`] by exact `route_id`.
    pub fn lookup_active_route(&self, route_id: &str) -> Option<ActiveFabricRoute> {
        unix_impl::lookup_active_route_unix(&self.inner, route_id)
    }

    /// Snapshot of all currently active live routes sorted by `route_id`.
    pub fn active_routes(&self) -> Vec<ActiveFabricRoute> {
        unix_impl::active_routes_unix(&self.inner)
    }

    /// Stable process-local handle identity key (used to scope single-flight
    /// route probes to this exact `FabricClientHandle` instance).
    pub fn identity_key(&self) -> usize {
        Arc::as_ptr(&self.inner) as usize
    }

    /// Remove a stale live route entry if its `local_listen_addr` still equals `failed_addr`
    /// (called when a loopback dial fails after a `fabricd` restart before the next heartbeat).
    pub fn invalidate_live_route_addr(&self, route_id: &str, failed_addr: SocketAddr) -> bool {
        unix_impl::invalidate_live_route_addr_unix(&self.inner, route_id, failed_addr)
    }

    /// Trigger a bounded single-flight background heartbeat/replay recovery (debounced by cooldown)
    /// when a hot-path loopback dial observes a dead `fabricd` ephemeral port.
    pub fn trigger_background_recovery(&self) {
        unix_impl::trigger_background_recovery_unix(&self.inner);
    }

    /// Monotonic availability generation for a currently active managed UDP route
    /// targeting `target_addr`, bumped on every registration/adoption/recovery (`Codex R4 F7`).
    pub fn managed_udp_route_availability_gen(
        &self,
        prefixes: &[&str],
        target_addr: &str,
    ) -> Option<u64> {
        unix_impl::managed_udp_route_availability_gen_unix(&self.inner, prefixes, target_addr)
    }

    /// Subscribe to live-route availability transitions (registration, recovery, invalidation).
    pub fn subscribe_route_events(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        Some(unix_impl::subscribe_route_events_unix(&self.inner))
    }

    /// Cancel the background heartbeat task cleanly and unregister all tracked L4 routes.
    pub async fn shutdown(&self) {
        unix_impl::shutdown_unix(&self.inner).await;
    }
}

#[cfg(not(unix))]
impl FabricClientHandle {
    /// Inert on non-Unix platforms (Windows): always returns `None` cleanly.
    pub async fn detect_and_connect() -> Option<Self> {
        None
    }

    /// Inert on non-Unix platforms (Windows): always returns `None` cleanly.
    pub async fn detect_and_connect_with_config(_config: FabricClientConfig) -> Option<Self> {
        None
    }

    pub fn health(&self) -> &HealthResponse {
        match self._never {}
    }

    pub fn business_id(&self) -> &str {
        match self._never {}
    }

    pub async fn set_policy(&self, _policy: FabricBusinessPolicy) {
        match self._never {}
    }

    pub async fn ensure_registered(&self) -> Result<RegisterBusinessResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn heartbeat_once(&self) -> Result<HeartbeatResponse, FabricClientError> {
        match self._never {}
    }

    pub fn spawn_heartbeat_loop(&self) {
        match self._never {}
    }

    pub async fn stop_heartbeat(&self) {
        match self._never {}
    }

    pub async fn register_route(
        &self,
        _req: RegisterRouteRequest,
    ) -> Result<RegisterRouteResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn register_tcp_route(
        &self,
        _route_id: impl Into<String>,
        _target_node_id: impl Into<String>,
        _target_addr: impl Into<String>,
        _bind_local: Option<SocketAddr>,
        _link_direction: LinkDirection,
        _network_scope: NetworkScope,
    ) -> Result<RegisterRouteResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn register_udp_route(
        &self,
        _route_id: impl Into<String>,
        _target_node_id: impl Into<String>,
        _target_addr: impl Into<String>,
        _bind_local: Option<SocketAddr>,
        _link_direction: LinkDirection,
        _network_scope: NetworkScope,
    ) -> Result<RegisterRouteResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn list_routes(&self) -> Result<Vec<ListedFabricRoute>, FabricClientError> {
        match self._never {}
    }

    pub async fn unregister_route(
        &self,
        _route_id: &str,
    ) -> Result<UnregisterRouteResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn fetch_node_quota_status(
        &self,
    ) -> Result<NodeQuotaStatusResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn get_routing_table(
        &self,
    ) -> Result<Option<FabricCarrierRoutingTable>, FabricClientError> {
        match self._never {}
    }

    pub async fn upsert_wg_interface(
        &self,
        _interface_id: &str,
        _req: UpsertWgInterfaceRequest,
    ) -> Result<WgInterfaceStatusResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn upsert_wg_peer(
        &self,
        _interface_id: &str,
        _peer_id: &str,
        _req: UpsertWgPeerRequest,
    ) -> Result<WgInterfaceStatusResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn delete_wg_peer(
        &self,
        _interface_id: &str,
        _peer_id: &str,
    ) -> Result<DeleteResourceResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn delete_wg_interface(
        &self,
        _interface_id: &str,
    ) -> Result<DeleteResourceResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn get_wg_interface_stats(
        &self,
        _interface_id: &str,
    ) -> Result<WgInterfaceStatusResponse, FabricClientError> {
        match self._never {}
    }

    pub fn socket_path(&self) -> &std::path::Path {
        match self._never {}
    }

    pub fn validate_trunk_attach_endpoint(
        &self,
        _attach_endpoint: &str,
    ) -> Result<PathBuf, FabricClientError> {
        match self._never {}
    }

    pub async fn trunk_capabilities(&self) -> Result<TrunkCapabilityResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn trunk_status(&self) -> Result<TrunkStatusResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn register_trunk_service(
        &self,
        _req: RegisterTrunkServiceRequest,
    ) -> Result<RegisterTrunkServiceResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn heartbeat_trunk_service(
        &self,
        _req: TrunkServiceHeartbeatRequest,
    ) -> Result<TrunkServiceHeartbeatResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn plan_trunk(
        &self,
        _req: PlanTrunkRequest,
    ) -> Result<PlanTrunkResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn dial_trunk(
        &self,
        _req: DialTrunkRequest,
    ) -> Result<DialTrunkResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn dial_trunk_with_timeout(
        &self,
        _req: DialTrunkRequest,
        _timeout: Duration,
    ) -> Result<DialTrunkResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn accept_trunk(
        &self,
        _req: AcceptTrunkRequest,
    ) -> Result<AcceptTrunkResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn delete_trunk_flow(
        &self,
        _flow_id: &str,
    ) -> Result<DeleteResourceResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn bind_ingress_endpoint(
        &self,
        _endpoint_id: impl Into<String>,
        _listen_addr: SocketAddr,
        _protocol: L4Protocol,
        _egress_node_id: impl Into<String>,
        _service_tag: impl Into<String>,
        _traffic_class: TrafficClass,
    ) -> Result<IngressEndpointStatus, FabricClientError> {
        match self._never {}
    }

    pub async fn delete_ingress_endpoint(
        &self,
        _endpoint_id: &str,
    ) -> Result<DeleteResourceResponse, FabricClientError> {
        match self._never {}
    }

    pub async fn list_reachable_exits(
        &self,
    ) -> Result<Vec<ReachableExitSummary>, FabricClientError> {
        match self._never {}
    }

    pub fn is_hard_exhausted(&self) -> bool {
        match self._never {}
    }

    pub fn last_quota_status(&self) -> Option<NodeQuotaStatusResponse> {
        match self._never {}
    }

    pub fn set_quota_sync_hook(&self, _hook: Option<QuotaSyncHook>) {
        match self._never {}
    }

    pub async fn tracked_route_ids(&self) -> Vec<String> {
        match self._never {}
    }

    pub async fn reconcile_routes(
        &self,
        _desired: Vec<RegisterRouteRequest>,
    ) -> Result<ReconcileReport, FabricClientError> {
        match self._never {}
    }

    pub async fn reconcile_managed_routes(
        &self,
        _managed_prefixes: &[&str],
        _desired: Vec<RegisterRouteRequest>,
    ) -> Result<ReconcileReport, FabricClientError> {
        match self._never {}
    }

    pub fn lookup_local_listen_addr(&self, _target_addr: SocketAddr) -> Option<SocketAddr> {
        match self._never {}
    }

    pub fn lookup_tcp_route_by_target(&self, _target_addr: SocketAddr) -> Option<ActiveFabricRoute> {
        match self._never {}
    }

    pub fn lookup_managed_tcp_route_by_target(
        &self,
        _prefixes: &[&str],
        _target_addr: SocketAddr,
    ) -> Option<ActiveFabricRoute> {
        match self._never {}
    }

    pub fn lookup_udp_route_by_target(&self, _target_addr: &str) -> Option<ActiveFabricRoute> {
        match self._never {}
    }

    pub fn lookup_managed_udp_route_by_target(
        &self,
        _prefixes: &[&str],
        _target_addr: &str,
    ) -> Option<ActiveFabricRoute> {
        match self._never {}
    }

    pub fn lookup_active_route(&self, _route_id: &str) -> Option<ActiveFabricRoute> {
        match self._never {}
    }

    pub fn active_routes(&self) -> Vec<ActiveFabricRoute> {
        match self._never {}
    }

    pub fn identity_key(&self) -> usize {
        match self._never {}
    }

    pub fn invalidate_live_route_addr(&self, _route_id: &str, _failed_addr: SocketAddr) -> bool {
        match self._never {}
    }

    pub fn trigger_background_recovery(&self) {
        match self._never {}
    }

    pub fn managed_udp_route_availability_gen(
        &self,
        _prefixes: &[&str],
        _target_addr: &str,
    ) -> Option<u64> {
        match self._never {}
    }

    pub fn subscribe_route_events(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        match self._never {}
    }

    pub async fn shutdown(&self) {
        match self._never {}
    }
}

// ============================================================================
// Unit & real Unix-socket integration tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_id_validation_matches_harbor_fabric_contract() {
        assert!(is_valid_route_id("mh-transit-hk:01.tcp_1"));
        assert!(!is_valid_route_id(""));
        assert!(!is_valid_route_id("."));
        assert!(!is_valid_route_id(".."));
        assert!(!is_valid_route_id("a..b"));
        assert!(!is_valid_route_id("a/b"));
        assert!(!is_valid_route_id("a?b"));
        assert!(!is_valid_route_id("a#b"));
        assert!(!is_valid_route_id("a b"));
        assert!(!is_valid_route_id(&"a".repeat(MAX_ROUTE_ID_LEN + 1)));
    }

    #[test]
    fn env_config_resolution_handles_socket_token_and_disabled() {
        let cfg = FabricClientConfig::from_env_lookup(|k| match k {
            ENV_FABRIC_SOCKET => Some(" /tmp/custom-fabricd.sock ".into()),
            ENV_FABRIC_TOKEN => Some(" super-secret-tok ".into()),
            ENV_FABRIC_DISABLED => Some("0".into()),
            _ => None,
        });
        assert_eq!(cfg.socket_path, PathBuf::from("/tmp/custom-fabricd.sock"));
        assert_eq!(cfg.auth_token.as_deref(), Some("super-secret-tok"));
        assert!(!cfg.disabled);
        let dbg = format!("{cfg:?}");
        assert!(
            !dbg.contains("super-secret-tok"),
            "Debug formatting must redact auth_token: {dbg}"
        );

        for truthy in ["1", "true", "TRUE", " yes ", "On"] {
            let d = FabricClientConfig::from_env_lookup(|k| {
                (k == ENV_FABRIC_DISABLED).then(|| truthy.to_owned())
            });
            assert!(d.disabled, "expected `{truthy}` to disable fabric client");
        }
    }

    #[test]
    fn wire_dtos_serialize_with_exact_harbor_fabric_v1_tags() {
        let mut reg = RegisterBusinessRequest::new("meshharbord", "MeshHarbor VPN Daemon", "tok");
        reg.allowed_targets = vec!["100.64.0.2:18443".into()];
        reg.allowed_peers = vec!["exit-hk-1".into()];
        reg.eligible_links = vec![EligibleLink {
            from_node: "entry-sz-1".into(),
            to_node: "exit-hk-1".into(),
            direction: LinkDirection::Unidirectional,
            scope: NetworkScope::PrivateIntranet,
            endpoint: "100.64.0.2:18443".into(),
            pinned_hops: vec![],
        }];
        let reg_val = serde_json::to_value(&reg).unwrap();
        assert_eq!(reg_val["business_id"], "meshharbord");
        assert_eq!(reg_val["default_traffic_class"], "interactive");
        assert_eq!(reg_val["quota_share_pct"], 100);
        assert_eq!(reg_val["eligible_links"][0]["direction"], "unidirectional");
        assert_eq!(reg_val["eligible_links"][0]["scope"], "private_intranet");

        let dbg = format!("{reg:?}");
        assert!(!dbg.contains("\"tok\""), "auth_token must be redacted");

        let mut route = RegisterRouteRequest::udp(
            "meshharbord",
            "mh-udp-1",
            "exit-hk-1",
            "100.64.0.2:18443",
        );
        route.link_direction = LinkDirection::Bidirectional;
        route.stream_direction = StreamDirection::UnidirectionalOutbound;
        route.network_scope = NetworkScope::ReverseTunnel;
        route.dataplane_mode = RouteDataplaneMode::UdpBatch;
        let route_val = serde_json::to_value(&route).unwrap();
        assert_eq!(route_val["protocol"], "udp");
        assert_eq!(route_val["traffic_class"], "realtime_udp");
        assert_eq!(route_val["link_direction"], "bidirectional");
        assert_eq!(route_val["stream_direction"], "unidirectional_outbound");
        assert_eq!(route_val["network_scope"], "reverse_tunnel");
        assert_eq!(route_val["dataplane_mode"], "udp_batch");

        assert_eq!(
            serde_json::to_value(TrafficClass::Control).unwrap(),
            "control"
        );
        assert_eq!(
            serde_json::from_str::<TrafficClass>("\"control\"").unwrap(),
            TrafficClass::Control
        );
        assert_eq!(
            serde_json::to_value(CarrierBillingMode::Bidirectional2x).unwrap(),
            "bidirectional2x"
        );
        assert_eq!(
            serde_json::to_value(CarrierBillingMode::EgressOnly).unwrap(),
            "egress_only"
        );
        assert_eq!(heartbeat_interval_for_ttl(60), Duration::from_secs(20));
        assert_eq!(heartbeat_interval_for_ttl(2), Duration::from_secs(1));

        // `GET /v1/routes` `ListedFabricRoute.dataplane_mode` round-trip and legacy omission.
        let listed_udp: ListedFabricRoute = serde_json::from_str(
            r#"{
                "route_id": "hf-b-relay-1",
                "business_id": "meshharbor-relay",
                "protocol": "udp",
                "target_node_id": "hyonix-la",
                "target_addr": "38.240.55.68:3478",
                "local_listen_addr": "127.0.0.1:41234",
                "kernel_fastpath": true,
                "persistent": true,
                "effective_chain": ["isvoro-hk", "hyonix-hk", "hyonix-la"],
                "dataplane_mode": "udp_batch"
            }"#,
        )
        .unwrap();
        assert_eq!(listed_udp.dataplane_mode.as_deref(), Some("udp_batch"));
        assert_eq!(listed_udp.protocol, L4Protocol::Udp);

        let listed_legacy: ListedFabricRoute = serde_json::from_str(
            r#"{
                "route_id": "hf-b-relay-legacy",
                "business_id": "meshharbor-relay",
                "protocol": "udp",
                "local_listen_addr": "127.0.0.1:41235",
                "effective_chain": ["isvoro-hk", "hyonix-la"]
            }"#,
        )
        .unwrap();
        assert_eq!(listed_legacy.dataplane_mode, None);
    }

    #[test]
    fn trunk_golden_json_vectors_match_harbor_fabric_and_redact_secrets() {
        // 1. Golden DialTrunkRequest matching HarborFabric/crates/fabric-proto/src/trunk.rs
        let spec_dial_req_json = r#"{
            "business_id": "meshharbord",
            "dst_node_id": "hyonix-la",
            "service_tag": "mh.cp.v3",
            "mode": "e2e_tls13",
            "traffic_class": "bulk",
            "bundle_id": "0123456789abcdef0123456789abcdef",
            "lane_index": 0,
            "lane_count": 8,
            "authorization_ref": "cap-secret-token-xyz",
            "bounded_transfer_bytes": 17179869184
        }"#;
        let dial_req: DialTrunkRequest = serde_json::from_str(spec_dial_req_json).unwrap();
        assert_eq!(dial_req.business_id, "meshharbord");
        assert_eq!(dial_req.dst_node_id, "hyonix-la");
        assert_eq!(dial_req.service_tag, "mh.cp.v3");
        assert_eq!(dial_req.mode, TrunkProtectionMode::E2eTls13);
        assert_eq!(dial_req.cipher, TrunkCipherDto::Auto);
        assert_eq!(dial_req.traffic_class, TrafficClass::Bulk);
        assert_eq!(dial_req.lane_index, 0);
        assert_eq!(dial_req.lane_count, 8);
        assert_eq!(dial_req.bounded_transfer_bytes, Some(16 * 1024 * 1024 * 1024));
        assert!(dial_req.validate().is_ok());

        let dbg_req = format!("{dial_req:?}");
        assert!(!dbg_req.contains("cap-secret-token-xyz"));
        assert!(dbg_req.contains("[REDACTED]"));

        // Optional bounded_transfer_bytes omitted cleanly when None for wire parity.
        let mut no_bound = dial_req.clone();
        no_bound.bounded_transfer_bytes = None;
        let no_bound_json = serde_json::to_string(&no_bound).unwrap();
        assert!(!no_bound_json.contains("bounded_transfer_bytes"));

        // 2. Golden DialTrunkResponse + secret redaction
        let spec_dial_resp_json = r#"{
            "flow_id": "fedcba9876543210fedcba9876543210",
            "attach_endpoint": "unix:///run/harbor-fabric/trunk-data.sock",
            "attach_ticket": "one-time-attach-secret",
            "route_generation": 42,
            "effective_chain": ["hyonix-hk", "hyonix-la"],
            "mode": "e2e_tls13",
            "cipher": "aes_128_gcm",
            "attach_timeout_ms": 3000
        }"#;
        let resp: DialTrunkResponse = serde_json::from_str(spec_dial_resp_json).unwrap();
        assert_eq!(resp.cipher, TrunkCipherDto::Aes128Gcm);
        assert_eq!(resp.mode, TrunkProtectionMode::E2eTls13);
        assert_eq!(resp.route_generation, 42);
        assert_eq!(resp.effective_chain, ["hyonix-hk", "hyonix-la"]);
        let dbg_resp = format!("{resp:?}");
        assert!(!dbg_resp.contains("one-time-attach-secret"));
        assert!(dbg_resp.contains("[REDACTED]"));

        // 3. Golden TrunkErrorCode strings + hard-deny vs authorized-fallback invariants
        let matrix = [
            (TrunkErrorCode::TrunkUnavailable, "trunk_unavailable", false, true),
            (TrunkErrorCode::UnsupportedCapability, "unsupported_capability", false, true),
            (TrunkErrorCode::CarrierPolicyRejected, "carrier_policy_rejected", true, false),
            (TrunkErrorCode::AuthorizationRevoked, "authorization_revoked", true, false),
            (TrunkErrorCode::ReplayRejected, "replay_rejected", true, false),
            (TrunkErrorCode::QuotaExhausted, "quota_exhausted", true, false),
            (TrunkErrorCode::StaleGeneration, "stale_generation", false, false),
            (TrunkErrorCode::ServiceUnavailable, "service_unavailable", false, true),
            (TrunkErrorCode::DeliveryUncertain, "delivery_uncertain", false, false),
        ];
        for (code, wire, hard_deny, fallback) in matrix {
            assert_eq!(code.as_str(), wire);
            assert_eq!(TrunkErrorCode::from_api_code(wire), Some(code));
            assert_eq!(code.is_hard_deny(), hard_deny);
            assert_eq!(code.allows_authorized_fallback(), fallback);
            let err = FabricClientError::Api {
                status: 403,
                code: wire.into(),
                message: "test".into(),
            };
            assert_eq!(err.trunk_error_code(), Some(code));
            assert_eq!(err.is_trunk_hard_deny(), hard_deny);
            assert_eq!(err.allows_trunk_authorized_fallback(), fallback);
        }

        // 4. TrunkLocalTarget zero-SSRF validation & AcceptPull serialization
        assert_eq!(
            serde_json::to_string(&TrunkLocalTarget::AcceptPull).unwrap(),
            r#"{"kind":"accept_pull"}"#
        );
        assert!(TrunkLocalTarget::AcceptPull.validate().is_ok());
        assert!(TrunkLocalTarget::LoopbackTcp {
            addr: "127.0.0.1:19443".parse().unwrap(),
        }
        .validate()
        .is_ok());
        assert!(TrunkLocalTarget::LoopbackTcp {
            addr: "8.8.8.8:443".parse().unwrap(),
        }
        .validate()
        .is_err());
        assert!(TrunkLocalTarget::UnixSocket {
            path: "/run/../etc/passwd".into(),
        }
        .validate()
        .is_err());

        // 5. attach_endpoint confinement check
        let default_ctrl = std::path::Path::new(DEFAULT_SOCKET_PATH);
        assert_eq!(
            validate_trunk_attach_endpoint(DEFAULT_TRUNK_DATA_SOCKET_URI, default_ctrl).unwrap(),
            PathBuf::from(DEFAULT_TRUNK_DATA_SOCKET_PATH)
        );
        let custom_ctrl = std::path::Path::new("/tmp/test-fabric/fabricd.sock");
        assert_eq!(
            validate_trunk_attach_endpoint("unix:///tmp/test-fabric/trunk-data.sock", custom_ctrl)
                .unwrap(),
            PathBuf::from("/tmp/test-fabric/trunk-data.sock")
        );
        for bad in [
            "tcp://127.0.0.1:27443",
            "unix:///etc/passwd",
            "unix:///run/harbor-fabric-evil/trunk-data.sock",
            "unix:///run/harbor-fabric/../other/trunk-data.sock",
            "unix:///trunk-data.sock",
            "unix://relative.sock",
        ] {
            assert!(
                validate_trunk_attach_endpoint(bad, default_ctrl).is_err(),
                "expected attach_endpoint rejection: {bad}"
            );
        }
    }

    #[cfg(unix)]
    mod unix_tests {
        use super::*;
        use std::collections::HashMap;
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;
        use tokio::sync::{Mutex, watch};

        #[derive(Default)]
        struct MockFabricState {
            expected_token: Option<String>,
            lease_ttl_secs: u64,
            lease_seq: AtomicU64,
            businesses: Mutex<HashMap<String, (RegisterBusinessRequest, String)>>,
            routes: Mutex<HashMap<String, RegisterRouteRequest>>,
            persistent_route_ids: Mutex<std::collections::HashSet<String>>,
            hard_exhausted: AtomicBool,
            health_calls: AtomicUsize,
            register_calls: AtomicUsize,
            heartbeat_calls: AtomicUsize,
            route_register_calls: AtomicUsize,
            route_delete_calls: AtomicUsize,
            status_calls: AtomicUsize,
            deleted_route_ids: Mutex<Vec<String>>,
            register_delay_ms: AtomicU64,
            route_register_delay_ms: AtomicU64,
            fail_next_delete: AtomicBool,
            list_routes_status_override: AtomicU64,
            next_ephemeral_port: AtomicU64,
            routing_table_response: Mutex<Option<(u16, serde_json::Value)>>,
        }

        impl MockFabricState {
            fn new(expected_token: Option<&str>, lease_ttl_secs: u64) -> Arc<Self> {
                Arc::new(Self {
                    expected_token: expected_token.map(str::to_owned),
                    lease_ttl_secs,
                    next_ephemeral_port: AtomicU64::new(41001),
                    ..Self::default()
                })
            }

            async fn simulate_restart(&self) {
                self.businesses.lock().await.clear();
                self.routes.lock().await.clear();
                self.next_ephemeral_port.fetch_add(1000, Ordering::SeqCst);
            }
        }

        struct MockFabricServer {
            _dir: tempfile::TempDir,
            socket_path: PathBuf,
            stop_tx: watch::Sender<bool>,
            task: tokio::task::JoinHandle<()>,
        }

        impl MockFabricServer {
            async fn start(state: Arc<MockFabricState>) -> Self {
                let dir = tempfile::tempdir().expect("tempdir");
                let socket_path = dir.path().join("fabricd.sock");
                let listener = UnixListener::bind(&socket_path).expect("bind mock fabricd sock");
                let (stop_tx, mut stop_rx) = watch::channel(false);
                let st = Arc::clone(&state);
                let task = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            _ = stop_rx.changed() => {
                                if *stop_rx.borrow() {
                                    break;
                                }
                            }
                            accepted = listener.accept() => {
                                let Ok((mut stream, _)) = accepted else { break; };
                                let st_conn = Arc::clone(&st);
                                tokio::spawn(async move {
                                    handle_mock_conn(&mut stream, &st_conn).await;
                                });
                            }
                        }
                    }
                });
                Self {
                    _dir: dir,
                    socket_path,
                    stop_tx,
                    task,
                }
            }

            async fn stop(self) {
                self.stop_tx.send_replace(true);
                let _ = self.task.await;
            }
        }

        async fn read_mock_request(
            stream: &mut tokio::net::UnixStream,
        ) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
            let mut buf = Vec::with_capacity(1024);
            let mut chunk = [0_u8; 2048];
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
                let n = stream.read(&mut chunk).await.ok()?;
                if n == 0 {
                    return None;
                }
                buf.extend_from_slice(&chunk[..n]);
            };
            let head = std::str::from_utf8(&buf[..header_end]).ok()?;
            let mut lines = head.split("\r\n");
            let req_line = lines.next()?;
            let mut parts = req_line.split_whitespace();
            let method = parts.next()?.to_owned();
            let path = parts.next()?.to_owned();
            let mut headers = HashMap::new();
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                }
            }
            let content_len: usize = headers
                .get("content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let mut body = buf[header_end + 4..].to_vec();
            if body.len() < content_len {
                let start = body.len();
                body.resize(content_len, 0);
                stream.read_exact(&mut body[start..]).await.ok()?;
            } else {
                body.truncate(content_len);
            }
            Some((method, path, headers, body))
        }

        async fn write_mock_json<T: Serialize>(
            stream: &mut tokio::net::UnixStream,
            status: u16,
            val: &T,
        ) {
            let body = serde_json::to_vec(val).unwrap();
            let head = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.flush().await;
        }

        async fn handle_mock_conn(
            stream: &mut tokio::net::UnixStream,
            state: &MockFabricState,
        ) {
            let Some((method, path, headers, body)) = read_mock_request(stream).await else {
                return;
            };
            let token_hdr = headers.get("x-fabric-token").map(String::as_str);

            match (method.as_str(), path.as_str()) {
                ("GET", "/v1/health") => {
                    state.health_calls.fetch_add(1, Ordering::SeqCst);
                    let resp = HealthResponse {
                        status: "ok".into(),
                        node_id: "vps-hk-01".into(),
                        version: "0.2.0-mock".into(),
                        protocol: PROTOCOL_VERSION.into(),
                        kernel_fastpath: true,
                        dataplane_name: "linux-kernel-splice".into(),
                        capabilities: DataplaneCapabilityStatus {
                            splice_zero_copy: true,
                            udp_reuseport: true,
                            udp_batch_mmsg: true,
                            ..Default::default()
                        },
                        active_businesses: state.businesses.lock().await.len(),
                        active_routes: state.routes.lock().await.len(),
                    };
                    write_mock_json(stream, 200, &resp).await;
                }
                ("POST", "/v1/businesses/register") => {
                    state.register_calls.fetch_add(1, Ordering::SeqCst);
                    let delay = state.register_delay_ms.load(Ordering::SeqCst);
                    if delay > 0 {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                    let req: RegisterBusinessRequest = serde_json::from_slice(&body).unwrap();
                    if let Some(ref expected) = state.expected_token
                        && (req.auth_token != *expected || token_hdr != Some(expected.as_str()))
                    {
                        write_mock_json(
                            stream,
                            401,
                            &ApiErrorResponse {
                                code: "invalid_auth_token".into(),
                                error: "missing or invalid X-Fabric-Token".into(),
                            },
                        )
                        .await;
                        return;
                    }
                    let seq = state.lease_seq.fetch_add(1, Ordering::SeqCst) + 1;
                    let lease_id = format!("lease-{}-{seq}", req.business_id);
                    state
                        .businesses
                        .lock()
                        .await
                        .insert(req.business_id.clone(), (req, lease_id.clone()));
                    write_mock_json(
                        stream,
                        200,
                        &RegisterBusinessResponse {
                            lease_id,
                            ttl_secs: state.lease_ttl_secs,
                        },
                    )
                    .await;
                }
                ("POST", "/v1/businesses/heartbeat") => {
                    state.heartbeat_calls.fetch_add(1, Ordering::SeqCst);
                    let req: HeartbeatRequest = serde_json::from_slice(&body).unwrap();
                    let biz_map = state.businesses.lock().await;
                    let Some((_, active_lease)) = biz_map.get(&req.business_id) else {
                        write_mock_json(
                            stream,
                            404,
                            &ApiErrorResponse {
                                code: "business_not_found".into(),
                                error: format!("business `{}` is not registered", req.business_id),
                            },
                        )
                        .await;
                        return;
                    };
                    if *active_lease != req.lease_id {
                        write_mock_json(
                            stream,
                            401,
                            &ApiErrorResponse {
                                code: "invalid_lease".into(),
                                error: "lease_id mismatch".into(),
                            },
                        )
                        .await;
                        return;
                    }
                    let active_routes = state
                        .routes
                        .lock()
                        .await
                        .values()
                        .filter(|r| r.business_id == req.business_id)
                        .count();
                    write_mock_json(
                        stream,
                        200,
                        &HeartbeatResponse {
                            lease_id: req.lease_id,
                            ttl_secs: state.lease_ttl_secs,
                            active_routes,
                        },
                    )
                    .await;
                }
                ("POST", "/v1/routes/register") => {
                    state.route_register_calls.fetch_add(1, Ordering::SeqCst);
                    let delay = state.route_register_delay_ms.load(Ordering::SeqCst);
                    if delay > 0 {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                    let req: RegisterRouteRequest = serde_json::from_slice(&body).unwrap();
                    let biz_opt = state
                        .businesses
                        .lock()
                        .await
                        .get(&req.business_id)
                        .map(|(b, _)| b.clone());
                    let Some(biz) = biz_opt else {
                        write_mock_json(
                            stream,
                            404,
                            &ApiErrorResponse {
                                code: "business_not_found".into(),
                                error: "business not registered".into(),
                            },
                        )
                        .await;
                        return;
                    };
                    if !biz.auth_token.is_empty() && token_hdr != Some(biz.auth_token.as_str()) {
                        write_mock_json(
                            stream,
                            401,
                            &ApiErrorResponse {
                                code: "invalid_auth_token".into(),
                                error: "token mismatch".into(),
                            },
                        )
                        .await;
                        return;
                    }
                    if !biz.allowed_targets.is_empty()
                        && !biz.allowed_targets.iter().any(|t| t == &req.target_addr)
                    {
                        write_mock_json(
                            stream,
                            403,
                            &ApiErrorResponse {
                                code: "target_not_allowed".into(),
                                error: "target denied by policy".into(),
                            },
                        )
                        .await;
                        return;
                    }
                    if !biz.allowed_peers.is_empty()
                        && !biz.allowed_peers.iter().any(|p| p == &req.target_node_id)
                    {
                        write_mock_json(
                            stream,
                            403,
                            &ApiErrorResponse {
                                code: "peer_not_allowed".into(),
                                error: "peer denied by policy".into(),
                            },
                        )
                        .await;
                        return;
                    }
                    let listen_addr = req.bind_local.unwrap_or_else(|| {
                        let port = state.next_ephemeral_port.fetch_add(1, Ordering::SeqCst) as u16;
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
                    });
                    let resp = RegisterRouteResponse {
                        route_id: req.route_id.clone(),
                        local_listen_addr: listen_addr,
                        next_hop_addr: req.target_addr.clone(),
                        effective_chain: vec!["vps-hk-01".into(), req.target_node_id.clone()],
                        kernel_fastpath: true,
                        direction: req.link_direction,
                        scope: req.network_scope,
                    };
                    state.routes.lock().await.insert(req.route_id.clone(), req);
                    write_mock_json(stream, 200, &resp).await;
                }
                ("GET", "/v1/routes") => {
                    let status_override = state.list_routes_status_override.load(Ordering::SeqCst);
                    if status_override != 0 {
                        write_mock_json(
                            stream,
                            status_override as u16,
                            &ApiErrorResponse {
                                code: if status_override == 404 {
                                    "not_found".into()
                                } else {
                                    "internal_error".into()
                                },
                                error: format!("simulated GET /v1/routes HTTP {status_override}"),
                            },
                        )
                        .await;
                        return;
                    }
                    let persistent_ids = state.persistent_route_ids.lock().await.clone();
                    let routes = state
                        .routes
                        .lock()
                        .await
                        .values()
                        .map(|r| ListedFabricRoute {
                            route_id: r.route_id.clone(),
                            business_id: r.business_id.clone(),
                            protocol: r.protocol,
                            target_node_id: r.target_node_id.clone(),
                            target_addr: r.target_addr.clone(),
                            local_listen_addr: None,
                            kernel_fastpath: true,
                            persistent: persistent_ids.contains(&r.route_id),
                            effective_chain: Vec::new(),
                            dataplane_mode: None,
                        })
                        .collect();
                    write_mock_json(stream, 200, &ListRoutesResponse { routes }).await;
                }
                ("GET", "/v1/status") => {
                    state.status_calls.fetch_add(1, Ordering::SeqCst);
                    let exhausted = state.hard_exhausted.load(Ordering::SeqCst);
                    let resp = NodeQuotaStatusResponse {
                        node_id: "vps-hk-01".into(),
                        billing_mode: CarrierBillingMode::Bidirectional2x,
                        monthly_quota_bytes: Some(1_000_000_000),
                        soft_limit_pct: 80,
                        hard_limit_pct: 95,
                        soft_limit_bytes: Some(800_000_000),
                        hard_limit_bytes: Some(950_000_000),
                        uplink_bytes: if exhausted { 240_000_000 } else { 10_000_000 },
                        downlink_bytes: if exhausted { 240_000_000 } else { 10_000_000 },
                        raw_billed_bytes: if exhausted { 960_000_000 } else { 40_000_000 },
                        calibrated_offset_bytes: 0,
                        effective_billed_bytes: if exhausted { 960_000_000 } else { 40_000_000 },
                        quota_used_ratio: Some(if exhausted { 0.96 } else { 0.04 }),
                        quota_elapsed_ratio: 0.5,
                        soft_throttled: exhausted,
                        hard_exhausted: exhausted,
                        period_start_utc: "2026-12-01T00:00:00Z".into(),
                        period_end_utc: "2027-01-01T00:00:00Z".into(),
                        businesses: vec![],
                    };
                    write_mock_json(stream, 200, &resp).await;
                }
                ("GET", "/v1/routing/table") => {
                    let configured = state.routing_table_response.lock().await.clone();
                    if let Some((status, val)) = configured {
                        write_mock_json(stream, status, &val).await;
                    } else {
                        write_mock_json(
                            stream,
                            404,
                            &ApiErrorResponse {
                                code: "not_found".into(),
                                error: "routing table endpoint unsupported".into(),
                            },
                        )
                        .await;
                    }
                }
                ("DELETE", p) if p.starts_with("/v1/routes/") => {
                    state.route_delete_calls.fetch_add(1, Ordering::SeqCst);
                    if state.fail_next_delete.swap(false, Ordering::SeqCst) {
                        write_mock_json(
                            stream,
                            500,
                            &ApiErrorResponse {
                                code: "internal_error".into(),
                                error: "simulated transient delete failure".into(),
                            },
                        )
                        .await;
                        return;
                    }
                    let route_id = &p["/v1/routes/".len()..];
                    if !body.is_empty() {
                        let req: UnregisterRouteRequest = serde_json::from_slice(&body).unwrap();
                        assert_eq!(req.route_id, route_id);
                    }
                    let removed = state.routes.lock().await.remove(route_id).is_some();
                    if removed {
                        state
                            .deleted_route_ids
                            .lock()
                            .await
                            .push(route_id.to_owned());
                        write_mock_json(
                            stream,
                            200,
                            &UnregisterRouteResponse {
                                route_id: route_id.to_owned(),
                                removed: true,
                            },
                        )
                        .await;
                    } else {
                        write_mock_json(
                            stream,
                            404,
                            &ApiErrorResponse {
                                code: "route_not_found".into(),
                                error: format!("route `{route_id}` not found"),
                            },
                        )
                        .await;
                    }
                }
                _ => {
                    write_mock_json(
                        stream,
                        404,
                        &ApiErrorResponse {
                            code: "not_found".into(),
                            error: format!("unhandled {method} {path}"),
                        },
                    )
                    .await;
                }
            }
        }

        #[tokio::test]
        async fn graceful_fallback_when_socket_absent_or_disabled() {
            let dir = tempfile::tempdir().unwrap();
            let absent = dir.path().join("does-not-exist.sock");
            assert!(
                FabricClientHandle::detect_and_connect_with_config(FabricClientConfig::for_socket(
                    &absent
                ))
                .await
                .is_none(),
                "missing socket must return None cleanly"
            );

            // Even when a live socket exists, `disabled = true` must short-circuit without connecting.
            let state = MockFabricState::new(None, 30);
            let server = MockFabricServer::start(Arc::clone(&state)).await;
            let mut cfg = FabricClientConfig::for_socket(&server.socket_path);
            cfg.disabled = true;
            assert!(
                FabricClientHandle::detect_and_connect_with_config(cfg)
                    .await
                    .is_none()
            );
            assert_eq!(state.health_calls.load(Ordering::SeqCst), 0);
            server.stop().await;
        }

        #[tokio::test]
        async fn full_unix_socket_round_trip_and_hard_exhausted_propagation() {
            let state = MockFabricState::new(Some("mh-fabric-secret"), 60);
            let server = MockFabricServer::start(Arc::clone(&state)).await;

            let mut cfg = FabricClientConfig::for_socket(&server.socket_path);
            cfg.auth_token = Some("mh-fabric-secret".into());

            let client = FabricClientHandle::detect_and_connect_with_config(cfg)
                .await
                .expect("should connect to mock fabricd");
            assert_eq!(client.health().node_id, "vps-hk-01");
            assert!(client.health().kernel_fastpath);
            assert_eq!(client.business_id(), DEFAULT_BUSINESS_ID);

            // Push explicit L4 policy (zero user secrets).
            client
                .set_policy(FabricBusinessPolicy {
                    allowed_targets: vec![
                        "100.64.0.2:18443".into(),
                        "100.64.0.3:18443".into(),
                    ],
                    allowed_peers: vec!["exit-hk-1".into(), "exit-jp-1".into()],
                    eligible_links: vec![EligibleLink {
                        from_node: "vps-hk-01".into(),
                        to_node: "exit-hk-1".into(),
                        direction: LinkDirection::Unidirectional,
                        scope: NetworkScope::PrivateIntranet,
                        endpoint: "100.64.0.2:18443".into(),
                        pinned_hops: vec![],
                    }],
                    default_traffic_class: TrafficClass::Interactive,
                    quota_share_pct: 100,
                })
                .await;

            // 1. Register business
            let lease = client.ensure_registered().await.unwrap();
            assert_eq!(lease.ttl_secs, 60);
            assert!(lease.lease_id.starts_with("lease-meshharbord-"));

            // 2. Heartbeat (0 routes)
            let hb0 = client.heartbeat_once().await.unwrap();
            assert_eq!(hb0.lease_id, lease.lease_id);
            assert_eq!(hb0.active_routes, 0);

            // 3. Register TCP & UDP L4 forwarding routes
            let tcp_resp = client
                .register_tcp_route(
                    "mh-tcp-hk",
                    "exit-hk-1",
                    "100.64.0.2:18443",
                    None,
                    LinkDirection::Unidirectional,
                    NetworkScope::PrivateIntranet,
                )
                .await
                .unwrap();
            assert_eq!(tcp_resp.route_id, "mh-tcp-hk");
            assert_eq!(tcp_resp.effective_chain, vec!["vps-hk-01", "exit-hk-1"]);
            assert!(tcp_resp.kernel_fastpath);

            let udp_resp = client
                .register_udp_route(
                    "mh-udp-jp",
                    "exit-jp-1",
                    "100.64.0.3:18443",
                    None,
                    LinkDirection::Unidirectional,
                    NetworkScope::PrivateIntranet,
                )
                .await
                .unwrap();
            assert_eq!(udp_resp.route_id, "mh-udp-jp");

            // Unlisted target is rejected by fabricd policy enforcement.
            let denied = client
                .register_tcp_route(
                    "mh-denied",
                    "exit-hk-1",
                    "198.51.100.99:443",
                    None,
                    LinkDirection::Unidirectional,
                    NetworkScope::PublicInternet,
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    denied,
                    FabricClientError::Api {
                        status: 403,
                        ref code,
                        ..
                    } if code == "target_not_allowed"
                ),
                "unexpected error: {denied:?}"
            );

            // Heartbeat reports 2 active routes.
            let hb1 = client.heartbeat_once().await.unwrap();
            assert_eq!(hb1.active_routes, 2);
            assert_eq!(
                client.tracked_route_ids().await,
                vec!["mh-tcp-hk".to_string(), "mh-udp-jp".to_string()]
            );

            // 4. Quota status polling & `hard_exhausted` propagation + hook
            let hook_seen = Arc::new(AtomicBool::new(false));
            let hook_seen_c = Arc::clone(&hook_seen);
            client.set_quota_sync_hook(Some(Arc::new(move |s| {
                hook_seen_c.store(s.hard_exhausted, Ordering::SeqCst);
            })));

            let st0 = client.fetch_node_quota_status().await.unwrap();
            assert!(!st0.hard_exhausted);
            assert!(!client.is_hard_exhausted());
            assert!(!hook_seen.load(Ordering::SeqCst));

            state.hard_exhausted.store(true, Ordering::SeqCst);
            let st1 = client.fetch_node_quota_status().await.unwrap();
            assert!(st1.hard_exhausted);
            assert!(client.is_hard_exhausted());
            assert!(hook_seen.load(Ordering::SeqCst));
            assert!(
                client
                    .last_quota_status()
                    .is_some_and(|s| s.hard_exhausted && s.effective_billed_bytes == 960_000_000)
            );

            // 5. Explicit unregister of UDP route
            let unreg = client.unregister_route("mh-udp-jp").await.unwrap();
            assert!(unreg.removed);
            assert_eq!(client.tracked_route_ids().await, vec!["mh-tcp-hk"]);

            // 6. Shutdown automatically tears down remaining tracked TCP route
            client.shutdown().await;
            assert!(client.tracked_route_ids().await.is_empty());
            assert!(state.routes.lock().await.is_empty());
            let deleted = state.deleted_route_ids.lock().await.clone();
            assert_eq!(deleted, vec!["mh-udp-jp", "mh-tcp-hk"]);

            server.stop().await;
        }

        #[tokio::test]
        async fn auto_reregisters_and_replays_routes_after_simulated_fabricd_restart() {
            let state = MockFabricState::new(Some("restart-tok"), 30);
            let server = MockFabricServer::start(Arc::clone(&state)).await;

            let mut cfg = FabricClientConfig::for_socket(&server.socket_path);
            cfg.auth_token = Some("restart-tok".into());
            cfg.heartbeat_interval_override = Some(Duration::from_millis(30));

            let client = FabricClientHandle::detect_and_connect_with_config(cfg)
                .await
                .expect("connect mock fabricd");

            client
                .set_policy(FabricBusinessPolicy {
                    allowed_targets: vec!["100.64.0.9:18443".into()],
                    allowed_peers: vec!["exit-sg-1".into()],
                    eligible_links: vec![EligibleLink {
                        from_node: "vps-hk-01".into(),
                        to_node: "exit-sg-1".into(),
                        direction: LinkDirection::Unidirectional,
                        scope: NetworkScope::PrivateIntranet,
                        endpoint: "100.64.0.9:18443".into(),
                        pinned_hops: vec![],
                    }],
                    default_traffic_class: TrafficClass::Interactive,
                    quota_share_pct: 100,
                })
                .await;

            let initial_lease = client.ensure_registered().await.unwrap();
            client
                .register_tcp_route(
                    "mh-sg-transit",
                    "exit-sg-1",
                    "100.64.0.9:18443",
                    None,
                    LinkDirection::Unidirectional,
                    NetworkScope::PrivateIntranet,
                )
                .await
                .unwrap();
            assert_eq!(state.register_calls.load(Ordering::SeqCst), 1);

            // Spawn background heartbeat loop.
            client.spawn_heartbeat_loop();

            // Wait for at least one healthy background heartbeat.
            tokio::time::timeout(Duration::from_secs(2), async {
                while state.heartbeat_calls.load(Ordering::SeqCst) == 0 {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .expect("initial background heartbeat");

            // Simulate `fabricd` restart: clears in-memory businesses & routes so next
            // heartbeat returns `404 business_not_found`.
            state.simulate_restart().await;
            assert!(state.businesses.lock().await.is_empty());
            assert!(state.routes.lock().await.is_empty());

            // Wait for the background heartbeat loop to auto-re-register AND replay the route.
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let reg_count = state.register_calls.load(Ordering::SeqCst);
                    let has_route = state.routes.lock().await.contains_key("mh-sg-transit");
                    if reg_count >= 2 && has_route {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("heartbeat loop must auto-re-register and replay route after 404 business_not_found");

            let new_lease_id = state
                .businesses
                .lock()
                .await
                .get(DEFAULT_BUSINESS_ID)
                .map(|(_, l)| l.clone())
                .expect("business re-registered");
            assert_ne!(new_lease_id, initial_lease.lease_id);

            // Shutdown cancels heartbeat loop and cleanly deletes the replayed route.
            client.shutdown().await;
            assert!(state.routes.lock().await.is_empty());
            assert!(
                state
                    .deleted_route_ids
                    .lock()
                    .await
                    .iter()
                    .any(|id| id == "mh-sg-transit")
            );

            server.stop().await;
        }

        #[tokio::test]
        async fn concurrent_set_policy_during_registration_is_not_lost() {
            let state = MockFabricState::new(None, 60);
            state.register_delay_ms.store(120, Ordering::SeqCst);
            let server = MockFabricServer::start(Arc::clone(&state)).await;

            let client = FabricClientHandle::detect_and_connect_with_config(
                FabricClientConfig::for_socket(&server.socket_path),
            )
            .await
            .unwrap();

            client
                .set_policy(FabricBusinessPolicy {
                    allowed_targets: vec!["100.64.0.1:18443".into()],
                    allowed_peers: vec!["exit-1".into()],
                    ..Default::default()
                })
                .await;

            // Start registration with policy v1 (delayed by 120 ms on server).
            let c_reg = client.clone();
            let reg_task = tokio::spawn(async move { c_reg.ensure_registered().await });

            // Wait until the first registration RPC reaches the server, then update to policy v2
            // while v1 is still in flight.
            tokio::time::timeout(Duration::from_secs(2), async {
                while state.register_calls.load(Ordering::SeqCst) == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();

            client
                .set_policy(FabricBusinessPolicy {
                    allowed_targets: vec![
                        "100.64.0.1:18443".into(),
                        "100.64.0.2:18443".into(),
                    ],
                    allowed_peers: vec!["exit-1".into(), "exit-2".into()],
                    ..Default::default()
                })
                .await;

            reg_task.await.unwrap().unwrap();
            assert_eq!(state.register_calls.load(Ordering::SeqCst), 1);

            // Subsequent `ensure_registered` MUST detect `policy.gen != registered_policy_gen`
            // and push policy v2 instead of falsely treating v1 as clean!
            state.register_delay_ms.store(0, Ordering::SeqCst);
            client.ensure_registered().await.unwrap();
            assert_eq!(state.register_calls.load(Ordering::SeqCst), 2);
            let registered = state
                .businesses
                .lock()
                .await
                .get(DEFAULT_BUSINESS_ID)
                .map(|(b, _)| b.clone())
                .unwrap();
            assert_eq!(
                registered.allowed_targets,
                vec!["100.64.0.1:18443", "100.64.0.2:18443"]
            );

            client.shutdown().await;
            server.stop().await;
        }

        #[tokio::test]
        async fn failed_delete_keeps_route_tracked_for_shutdown_cleanup() {
            let state = MockFabricState::new(None, 60);
            let server = MockFabricServer::start(Arc::clone(&state)).await;

            let client = FabricClientHandle::detect_and_connect_with_config(
                FabricClientConfig::for_socket(&server.socket_path),
            )
            .await
            .unwrap();
            client.ensure_registered().await.unwrap();
            client
                .register_tcp_route(
                    "mh-retry-del",
                    "exit-1",
                    "100.64.0.1:18443",
                    None,
                    LinkDirection::Unidirectional,
                    NetworkScope::PrivateIntranet,
                )
                .await
                .unwrap();

            // Simulate transient 500 on first DELETE: route must remain tracked!
            state.fail_next_delete.store(true, Ordering::SeqCst);
            let err = client.unregister_route("mh-retry-del").await.unwrap_err();
            assert!(matches!(err, FabricClientError::Api { status: 500, .. }));
            assert_eq!(client.tracked_route_ids().await, vec!["mh-retry-del"]);
            assert!(state.routes.lock().await.contains_key("mh-retry-del"));

            // Shutdown retries DELETE and cleans up the route cleanly.
            client.shutdown().await;
            assert!(client.tracked_route_ids().await.is_empty());
            assert!(state.routes.lock().await.is_empty());
            assert_eq!(
                state.deleted_route_ids.lock().await.as_slice(),
                &["mh-retry-del".to_string()]
            );

            server.stop().await;
        }

        #[tokio::test]
        async fn concurrent_route_register_and_shutdown_leaves_zero_orphaned_routes() {
            let state = MockFabricState::new(None, 60);
            let server = MockFabricServer::start(Arc::clone(&state)).await;

            let client = FabricClientHandle::detect_and_connect_with_config(
                FabricClientConfig::for_socket(&server.socket_path),
            )
            .await
            .unwrap();
            client.ensure_registered().await.unwrap();

            state.route_register_delay_ms.store(120, Ordering::SeqCst);
            let c_reg = client.clone();
            let reg_task = tokio::spawn(async move {
                c_reg
                    .register_tcp_route(
                        "mh-race-route",
                        "exit-1",
                        "100.64.0.1:18443",
                        None,
                        LinkDirection::Unidirectional,
                        NetworkScope::PrivateIntranet,
                    )
                    .await
            });

            // Wait until `POST /v1/routes/register` is in flight on the server, then call shutdown.
            tokio::time::timeout(Duration::from_secs(2), async {
                while state.route_register_calls.load(Ordering::SeqCst) == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();

            client.shutdown().await;
            let reg_res = reg_task.await.unwrap();
            assert!(
                reg_res.is_err(),
                "route registration racing with shutdown must fail instead of returning an orphaned route"
            );
            assert!(
                state.routes.lock().await.is_empty(),
                "fabricd must have zero orphaned routes after concurrent register + shutdown"
            );
            assert!(client.tracked_route_ids().await.is_empty());

            server.stop().await;
        }

        #[test]
        fn deterministic_route_id_is_valid_stable_and_path_safe() {
            let messy = [
                ("mh-exit", "exit-hk-1", "100.64.0.22:18443"),
                ("mh-hop", "../etc/passwd", "100.64.0.30:18443"),
                ("mh-exit", "中文..node/name?x=1", "[fd72:6f6f:6d6c::2]:18443"),
                ("mh-exit", "", "10.200.0.2:18443"),
                ("mh-exit", &"a".repeat(200), "100.64.0.99:18443"),
            ];
            for (prefix, node, addr) in messy {
                let id1 = deterministic_route_id(prefix, node, addr);
                let id2 = deterministic_route_id(prefix, node, addr);
                assert_eq!(id1, id2);
                assert!(
                    is_valid_route_id(&id1),
                    "deterministic_route_id({prefix}, {node}, {addr}) produced invalid id `{id1}`"
                );
            }
            let a = deterministic_route_id("mh-exit", "exit-hk-1", "100.64.0.22:18443");
            let b = deterministic_route_id("mh-exit", "exit-hk-1", "100.64.0.23:18443");
            assert_ne!(a, b, "distinct target addresses must produce distinct route_ids");
        }

        #[tokio::test]
        async fn reconcile_routes_registers_once_updates_removes_stale_and_tolerates_partial_failure()
        {
            let state = MockFabricState::new(None, 60);
            let server = MockFabricServer::start(Arc::clone(&state)).await;

            let client = FabricClientHandle::detect_and_connect_with_config(
                FabricClientConfig::for_socket(&server.socket_path),
            )
            .await
            .unwrap();

            let addr_a: SocketAddr = "100.64.0.10:18443".parse().unwrap();
            let addr_b: SocketAddr = "100.64.0.11:18443".parse().unwrap();
            let addr_c: SocketAddr = "100.64.0.12:18443".parse().unwrap();
            let addr_denied: SocketAddr = "198.51.100.99:18443".parse().unwrap();

            client
                .set_policy(FabricBusinessPolicy {
                    allowed_targets: vec![
                        addr_a.to_string(),
                        addr_b.to_string(),
                        addr_c.to_string(),
                    ],
                    allowed_peers: vec![
                        "exit-a".into(),
                        "exit-b".into(),
                        "exit-c".into(),
                    ],
                    ..Default::default()
                })
                .await;

            let mk_req = |prefix: &str, node: &str, addr: SocketAddr, generation: u64| {
                let id = deterministic_route_id(prefix, node, &addr.to_string());
                let mut req =
                    RegisterRouteRequest::tcp(DEFAULT_BUSINESS_ID, id, node, addr.to_string());
                req.network_scope = NetworkScope::PrivateIntranet;
                req.dataplane_mode = RouteDataplaneMode::Splice;
                req.generation = generation;
                req
            };

            // 1. Initial reconcile registers both routes once and populates live lookup map.
            let r1 = client
                .reconcile_routes(vec![
                    mk_req("mh-exit", "exit-a", addr_a, 1),
                    mk_req("mh-exit", "exit-b", addr_b, 1),
                ])
                .await
                .unwrap();
            assert_eq!(
                r1,
                ReconcileReport {
                    kept: 0,
                    registered: 2,
                    updated: 0,
                    unregistered: 0,
                    failed: 0,
                }
            );
            assert_eq!(state.route_register_calls.load(Ordering::SeqCst), 2);
            let listen_a = client
                .lookup_local_listen_addr(addr_a)
                .expect("route A must be live");
            let listen_b = client
                .lookup_local_listen_addr(addr_b)
                .expect("route B must be live");
            assert_ne!(listen_a, listen_b);

            // 2. Second reconcile with unchanged routes (even with bumped generation) does ZERO RPCs!
            let r2 = client
                .reconcile_routes(vec![
                    mk_req("mh-exit", "exit-a", addr_a, 99),
                    mk_req("mh-exit", "exit-b", addr_b, 99),
                ])
                .await
                .unwrap();
            assert_eq!(
                r2,
                ReconcileReport {
                    kept: 2,
                    registered: 0,
                    updated: 0,
                    unregistered: 0,
                    failed: 0,
                }
            );
            assert_eq!(
                state.route_register_calls.load(Ordering::SeqCst),
                2,
                "steady-state reconcile must NOT re-register unchanged live routes"
            );

            // 3. Topology change: remove A, keep B, add C + one policy-denied target.
            //    Denied route fails gracefully without blocking B or C!
            let r3 = client
                .reconcile_routes(vec![
                    mk_req("mh-exit", "exit-b", addr_b, 100),
                    mk_req("mh-exit", "exit-c", addr_c, 100),
                    mk_req("mh-exit", "exit-c", addr_denied, 100),
                ])
                .await
                .unwrap();
            assert_eq!(
                r3,
                ReconcileReport {
                    kept: 1,
                    registered: 1,
                    updated: 0,
                    unregistered: 1,
                    failed: 1,
                }
            );
            assert_eq!(client.lookup_local_listen_addr(addr_a), None);
            assert_eq!(client.lookup_local_listen_addr(addr_b), Some(listen_b));
            assert!(client.lookup_local_listen_addr(addr_c).is_some());
            assert_eq!(client.lookup_local_listen_addr(addr_denied), None);

            client.shutdown().await;
            assert!(client.active_routes().is_empty());
            server.stop().await;
        }

        #[tokio::test]
        async fn replay_routes_after_fabricd_restart_refreshes_live_ephemeral_local_listen_addr() {
            let state = MockFabricState::new(Some("tok-replay"), 60);
            let server = MockFabricServer::start(Arc::clone(&state)).await;

            let mut cfg = FabricClientConfig::for_socket(&server.socket_path);
            cfg.auth_token = Some("tok-replay".into());
            let client = FabricClientHandle::detect_and_connect_with_config(cfg)
                .await
                .unwrap();

            let target: SocketAddr = "100.64.0.55:18443".parse().unwrap();
            client
                .set_policy(FabricBusinessPolicy {
                    allowed_targets: vec![target.to_string()],
                    allowed_peers: vec!["exit-sg-2".into()],
                    ..Default::default()
                })
                .await;

            let reg = client
                .register_tcp_route(
                    "mh-exit-sg2",
                    "exit-sg-2",
                    target.to_string(),
                    None,
                    LinkDirection::Unidirectional,
                    NetworkScope::PrivateIntranet,
                )
                .await
                .unwrap();
            let first_listen = reg.local_listen_addr;
            assert_eq!(client.lookup_local_listen_addr(target), Some(first_listen));

            // Simulate `fabricd` restart: loses all businesses/routes and allocates new ephemeral
            // ports (+1000 offset) on subsequent route registration.
            state.simulate_restart().await;
            let hb = client.heartbeat_once().await.unwrap();
            assert_eq!(hb.active_routes, 1);

            let refreshed_listen = client
                .lookup_local_listen_addr(target)
                .expect("live route table must be repopulated after replay");
            assert_ne!(
                refreshed_listen, first_listen,
                "replay_routes MUST refresh local_listen_addr to the newly bound ephemeral port"
            );
            let active = client.lookup_active_route("mh-exit-sg2").unwrap();
            assert_eq!(active.local_listen_addr, refreshed_listen);
            assert!(active.kernel_fastpath);

            // Stopping mock fabricd completely -> next heartbeat gets ConnectionRefused ->
            // immediately clears stale live_routes so data plane never dials dead loopback ports.
            server.stop().await;
            let _ = client.heartbeat_once().await;
            assert_eq!(
                client.lookup_local_listen_addr(target),
                None,
                "stale live route entries must be cleared immediately when fabricd becomes unreachable"
            );

            client.shutdown().await;
        }

        #[tokio::test]
        async fn codex_audit_regressions_heal_invalidated_route_prevent_replay_resurrection_and_enforce_prefix()
        {
            let state = MockFabricState::new(None, 60);
            let server = MockFabricServer::start(Arc::clone(&state)).await;

            let client = FabricClientHandle::detect_and_connect_with_config(
                FabricClientConfig::for_socket(&server.socket_path),
            )
            .await
            .unwrap();

            let target_a: SocketAddr = "100.64.0.61:18443".parse().unwrap();
            let target_b: SocketAddr = "100.64.0.62:18443".parse().unwrap();

            // 1. Register manual route + managed route for the SAME target_a:
            //    `lookup_managed_tcp_route_by_target(&["mh-exit-"], target_a)` must pick ONLY
            //    the managed route even though `"aaa-manual"` sorts lexicographically earlier!
            let manual_resp = client
                .register_tcp_route(
                    "aaa-manual",
                    "exit-a",
                    target_a.to_string(),
                    None,
                    LinkDirection::Unidirectional,
                    NetworkScope::PrivateIntranet,
                )
                .await
                .unwrap();
            let managed_id = deterministic_route_id("mh-exit", "exit-a", &target_a.to_string());
            let mut managed_req = RegisterRouteRequest::tcp(
                DEFAULT_BUSINESS_ID,
                managed_id.clone(),
                "exit-a",
                target_a.to_string(),
            );
            managed_req.network_scope = NetworkScope::PrivateIntranet;

            // Prefix boundary enforcement on additions: desired route outside `["mh-exit-"]`
            // must be rejected as `failed` without touching `"aaa-manual"`!
            let mut out_of_scope = RegisterRouteRequest::tcp(
                DEFAULT_BUSINESS_ID,
                "other-prefix-route",
                "exit-b",
                target_b.to_string(),
            );
            out_of_scope.network_scope = NetworkScope::PrivateIntranet;
            let rep = client
                .reconcile_managed_routes(&["mh-exit-"], vec![managed_req.clone(), out_of_scope])
                .await
                .unwrap();
            assert_eq!(rep.registered, 1);
            assert_eq!(rep.failed, 1);
            assert!(client.lookup_active_route("other-prefix-route").is_none());

            let picked = client
                .lookup_managed_tcp_route_by_target(&["mh-exit-"], target_a)
                .expect("managed lookup must find mh-exit-* route");
            assert_eq!(picked.route_id, managed_id);
            assert_ne!(picked.local_listen_addr, manual_resp.local_listen_addr);

            // 2. Finding #3: invalidating a live route while lease is STILL valid must be healed
            //    by a successful `heartbeat_once()`!
            let old_listen = picked.local_listen_addr;
            assert!(client.invalidate_live_route_addr(&managed_id, old_listen));
            assert!(client.lookup_active_route(&managed_id).is_none());
            client.heartbeat_once().await.unwrap();
            let healed = client
                .lookup_active_route(&managed_id)
                .expect("healthy heartbeat must restore invalidated live route");
            assert_ne!(healed.local_listen_addr, old_listen);

            // 3. Finding #8: a route whose DELETE failed transiently must NOT be resurrected
            //    when `fabricd` restarts and lease replay runs!
            state.fail_next_delete.store(true, Ordering::SeqCst);
            let _ = client.unregister_route("aaa-manual").await.unwrap_err();
            assert!(client.lookup_active_route("aaa-manual").is_none());
            state.simulate_restart().await;
            client.heartbeat_once().await.unwrap();
            assert!(
                !state.routes.lock().await.contains_key("aaa-manual"),
                "obsolete route with prior failed DELETE must NOT be resurrected by lease replay"
            );
            assert!(
                state.routes.lock().await.contains_key(&managed_id),
                "desired managed route must survive lease replay"
            );

            // 4. Finding #9: after shutdown, all live lookups immediately return None/empty.
            client.shutdown().await;
            assert!(client.lookup_active_route(&managed_id).is_none());
            assert!(client.lookup_local_listen_addr(target_a).is_none());
            assert!(client.active_routes().is_empty());

            server.stop().await;
        }

        #[tokio::test]
        async fn egress_if_serializes_conditionally_and_live_table_indexes_managed_udp_routes() {
            // 1. Wire compatibility: `egress_if: None` is omitted; `.with_egress_if("eth0")`
            //    serializes `"egress_if":"eth0"` and blank clears back to None.
            let plain = RegisterRouteRequest::udp(
                "meshharbor-relay",
                "mh-bb-111111111111",
                "meshharbor-backbone",
                "203.0.113.10:3478",
            );
            let plain_json = serde_json::to_string(&plain).unwrap();
            assert!(
                !plain_json.contains("egress_if"),
                "None egress_if must be omitted for backwards compatibility: {plain_json}"
            );
            let pinned = plain.clone().with_egress_if("eth0");
            assert_eq!(pinned.egress_if.as_deref(), Some("eth0"));
            let pinned_json = serde_json::to_string(&pinned).unwrap();
            assert!(pinned_json.contains(r#""egress_if":"eth0""#));
            let cleared = pinned.clone().with_egress_if("   ");
            assert_eq!(cleared.egress_if, None);

            // 2. End-to-end UDP route registration, managed prefix lookup, reconcile update on
            //    `egress_if` change, invalidation, and clean removal from `udp_by_target`.
            let state = MockFabricState::new(Some("tok-udp"), 60);
            let server = MockFabricServer::start(Arc::clone(&state)).await;

            let mut cfg = FabricClientConfig::for_socket(&server.socket_path);
            cfg.business_id = "meshharbor-relay".into();
            cfg.display_name = "MeshHarbor Relay".into();
            cfg.auth_token = Some("tok-udp".into());
            let client = FabricClientHandle::detect_and_connect_with_config(cfg)
                .await
                .unwrap();

            let target = "203.0.113.10:3478";
            client
                .set_policy(FabricBusinessPolicy {
                    allowed_targets: vec![target.into()],
                    allowed_peers: vec!["meshharbor-backbone".into()],
                    ..Default::default()
                })
                .await;

            let mut req_udp = RegisterRouteRequest::udp(
                "meshharbor-relay",
                "mh-bb-abcdef012345",
                "meshharbor-backbone",
                target,
            )
            .with_egress_if("eth0");
            req_udp.source_allowlist = vec!["127.0.0.1/32".into()];
            req_udp.dataplane_mode = RouteDataplaneMode::UdpBatch;

            let rep1 = client
                .reconcile_managed_routes(&["mh-bb-"], vec![req_udp.clone()])
                .await
                .unwrap();
            assert_eq!(rep1.registered, 1);

            // TCP target lookup must NOT return the UDP route.
            assert!(
                client
                    .lookup_tcp_route_by_target(target.parse().unwrap())
                    .is_none()
            );
            // UDP target lookup returns the exact managed route, enforcing prefixes.
            let found = client
                .lookup_managed_udp_route_by_target(&["mh-bb-"], target)
                .expect("managed UDP route must be indexed by target");
            assert_eq!(found.route_id, "mh-bb-abcdef012345");
            assert_eq!(found.protocol, L4Protocol::Udp);
            assert!(
                client
                    .lookup_managed_udp_route_by_target(&["mh-other-"], target)
                    .is_none()
            );
            assert_eq!(
                client.lookup_udp_route_by_target(target).map(|r| r.route_id),
                Some("mh-bb-abcdef012345".into())
            );

            // Changing `egress_if` must trigger a reconcile update (not kept as identical).
            let req_udp_v2 = req_udp.clone().with_egress_if("eth1");
            let rep2 = client
                .reconcile_managed_routes(&["mh-bb-"], vec![req_udp_v2])
                .await
                .unwrap();
            assert_eq!(rep2.updated, 1);
            assert_eq!(rep2.kept, 0);

            // Invalidating the local listen addr removes it cleanly from `udp_by_target`.
            let updated_route = client.lookup_udp_route_by_target(target).unwrap();
            assert!(client.invalidate_live_route_addr(
                &updated_route.route_id,
                updated_route.local_listen_addr
            ));
            assert!(client.lookup_udp_route_by_target(target).is_none());

            // Re-registering and unregistering removes it cleanly as well.
            client.register_route(req_udp).await.unwrap();
            assert!(client.lookup_udp_route_by_target(target).is_some());
            client.unregister_route("mh-bb-abcdef012345").await.unwrap();
            assert!(client.lookup_udp_route_by_target(target).is_none());

            client.shutdown().await;
            server.stop().await;
        }

        #[tokio::test]
        async fn get_routing_table_handles_404_unconfigured_nested_and_flattened_contract_json() {
            // Verify exact snake_case enum tags per HarborFabric Carrier FIB wire contract.
            assert_eq!(
                serde_json::to_value(RoutingEnforcementMode::Disabled).unwrap(),
                "disabled"
            );
            assert_eq!(
                serde_json::to_value(RoutingEnforcementMode::Advisory).unwrap(),
                "advisory"
            );
            assert_eq!(
                serde_json::to_value(RoutingEnforcementMode::Enforce).unwrap(),
                "enforce"
            );
            assert_eq!(
                serde_json::to_value(CarrierTier::Tier1Cable).unwrap(),
                "tier1_cable"
            );
            assert_eq!(
                serde_json::to_value(CarrierTier::Tier2LocalIx).unwrap(),
                "tier2_local_ix"
            );
            assert_eq!(
                serde_json::to_value(CarrierTier::Tier3Backup).unwrap(),
                "tier3_backup"
            );
            assert_eq!(
                serde_json::to_value(RoutingMode::AutoCarrier).unwrap(),
                "auto_carrier"
            );
            assert_eq!(
                serde_json::to_value(RoutingMode::ManualOverride).unwrap(),
                "manual_override"
            );

            // Default RegisterRouteRequest omits operator_override/routing_mode for backwards compatibility.
            let plain = RegisterRouteRequest::udp("biz", "mh-bb-1", "po0-gz", "172.31.8.41:3478");
            let plain_json = serde_json::to_string(&plain).unwrap();
            assert!(!plain_json.contains("operator_override"));
            assert!(!plain_json.contains("routing_mode"));
            let mut override_req = plain.clone();
            override_req.operator_override = true;
            override_req.routing_mode = RoutingMode::ManualOverride;
            let override_val = serde_json::to_value(&override_req).unwrap();
            assert_eq!(override_val["operator_override"], true);
            assert_eq!(override_val["routing_mode"], "manual_override");

            let state = MockFabricState::new(Some("tok-rt"), 60);
            let server = MockFabricServer::start(Arc::clone(&state)).await;

            let mut cfg = FabricClientConfig::for_socket(&server.socket_path);
            cfg.auth_token = Some("tok-rt".into());
            let client = FabricClientHandle::detect_and_connect_with_config(cfg)
                .await
                .unwrap();

            // 1. Older fabricd returning 404 -> Ok(None).
            assert_eq!(client.get_routing_table().await.unwrap(), None);

            // 2. table_configured == false -> Ok(None).
            *state.routing_table_response.lock().await = Some((
                200,
                serde_json::json!({
                    "table_configured": false,
                    "table": null,
                    "neighbor_health": {}
                }),
            ));
            assert_eq!(client.get_routing_table().await.unwrap(), None);

            // 3. Nested CarrierRoutingTableResponse -> exact parsed fields.
            let sample_table = serde_json::json!({
                "version": 1,
                "generation": 7,
                "local_node_id": "po0-hk",
                "enforcement_mode": "enforce",
                "no_transit": false,
                "backup_only": false,
                "exempt_businesses": [],
                "authorized_neighbors": [
                    {
                        "peer_node_id": "po0-gz",
                        "display_name": "PO0(GZ)",
                        "allowed_ips": ["172.31.8.41"],
                        "forbidden_ips": ["81.71.126.162"],
                        "direction": "bidirectional",
                        "scope": "private_intranet",
                        "carrier_tier": "tier1_cable",
                        "carrier_name": "CCN",
                        "egress_if": "eth1",
                        "base_rtt_ms": 7.1,
                        "priority": 10,
                        "backup_only": false,
                        "probe_addr": "172.31.8.41:3478"
                    }
                ],
                "fib": {
                    "ruvds-fra": {
                        "dst_node_id": "ruvds-fra",
                        "dst_ips": ["80.64.27.15"],
                        "primary": {
                            "next_hop_node_id": "datawave-hk",
                            "next_hop_ip": "82.22.31.180",
                            "egress_if": null,
                            "scope": "public_internet",
                            "carrier_tier": "tier1_cable",
                            "carrier_name": "RETN",
                            "full_chain": ["po0-hk", "datawave-hk", "ruvds-fra"],
                            "est_rtt_ms": 152.6,
                            "priority": 10,
                            "backup_only": false,
                            "healthy": true
                        },
                        "backups": []
                    }
                },
                "default_route": {
                    "dst_node_id": "*",
                    "dst_ips": [],
                    "primary": {
                        "next_hop_node_id": "hyonix-hk",
                        "next_hop_ip": "103.131.130.148",
                        "egress_if": null,
                        "scope": "public_internet",
                        "carrier_tier": "tier1_cable",
                        "carrier_name": "GSL",
                        "full_chain": ["po0-hk", "hyonix-hk"],
                        "est_rtt_ms": 1.9,
                        "priority": 10,
                        "backup_only": false,
                        "healthy": true
                    },
                    "backups": []
                },
                "known_backbone_ips": ["172.31.8.41", "80.64.27.15", "203.0.113.55"]
            });
            *state.routing_table_response.lock().await = Some((
                200,
                serde_json::json!({
                    "table_configured": true,
                    "table": sample_table,
                    "neighbor_health": {
                        "po0-gz": { "healthy": true, "last_rtt_ms": 7.1 }
                    }
                }),
            ));
            let parsed = client
                .get_routing_table()
                .await
                .unwrap()
                .expect("configured routing table must deserialize");
            assert_eq!(parsed.local_node_id, "po0-hk");
            assert_eq!(parsed.enforcement_mode, RoutingEnforcementMode::Enforce);
            assert!(!parsed.no_transit);
            assert_eq!(parsed.authorized_neighbors.len(), 1);
            assert_eq!(parsed.authorized_neighbors[0].peer_node_id, "po0-gz");
            assert_eq!(
                parsed.authorized_neighbors[0].allowed_ips,
                vec!["172.31.8.41"]
            );
            assert_eq!(
                parsed.authorized_neighbors[0].forbidden_ips,
                vec!["81.71.126.162"]
            );
            assert_eq!(
                parsed.authorized_neighbors[0].egress_if.as_deref(),
                Some("eth1")
            );
            assert_eq!(
                parsed.authorized_neighbors[0].scope,
                Some(NetworkScope::PrivateIntranet)
            );
            assert_eq!(parsed.fib["ruvds-fra"].dst_ips, vec!["80.64.27.15"]);
            assert!(parsed.default_route.is_some());
            assert_eq!(
                parsed.known_backbone_ips,
                vec!["172.31.8.41", "80.64.27.15", "203.0.113.55"]
            );

            // 4. Flattened CarrierRoutingTableResponse -> also parses identically!
            *state.routing_table_response.lock().await = Some((
                200,
                serde_json::json!({
                    "table_configured": true,
                    "version": 1,
                    "generation": 8,
                    "local_node_id": "isvoro-hk",
                    "enforcement_mode": "advisory",
                    "no_transit": true,
                    "backup_only": false,
                    "authorized_neighbors": [],
                    "fib": {}
                }),
            ));
            let flat = client
                .get_routing_table()
                .await
                .unwrap()
                .expect("flattened routing table must deserialize");
            assert_eq!(flat.local_node_id, "isvoro-hk");
            assert_eq!(flat.enforcement_mode, RoutingEnforcementMode::Advisory);
            assert!(flat.no_transit);
            assert!(
                flat.known_backbone_ips.is_empty(),
                "omitted known_backbone_ips must default to empty for backwards compatibility"
            );

            client.shutdown().await;
            server.stop().await;
        }

        #[tokio::test]
        async fn reconcile_managed_routes_auto_prunes_orphan_non_persistent_routes() {
            let state = MockFabricState::new(Some("tok-orphan"), 60);

            // Seed pre-existing routes in `fabricd` BEFORE this `meshharbord` process connects
            // (simulating routes left behind by a prior daemon before an upgrade):
            // 1. Orphaned non-persistent `mh-bb-*` route owned by our business -> MUST be pruned!
            let orphan_bb = RegisterRouteRequest::udp(
                "meshharbor-relay",
                "mh-bb-orphan-old-1234",
                "old-relay-node",
                "203.0.113.99:3478",
            );
            // 2. Persistent `mh-bb-*` route owned by our business -> MUST be preserved!
            let persistent_bb = RegisterRouteRequest::udp(
                "meshharbor-relay",
                "mh-bb-persistent-pin",
                "pinned-node",
                "203.0.113.88:3478",
            );
            // 3. Non-persistent `mh-bb-*` route owned by a DIFFERENT business -> MUST be preserved!
            let other_biz_bb = RegisterRouteRequest::udp(
                "other-service",
                "mh-bb-other-biz-5678",
                "other-node",
                "203.0.113.77:3478",
            );
            // 4. Non-persistent route owned by our business OUTSIDE `mh-bb-` prefix -> MUST be preserved!
            let unrelated_prefix = RegisterRouteRequest::tcp(
                "meshharbor-relay",
                "mh-exit-unrelated-9999",
                "exit-node",
                "203.0.113.66:443",
            );
            {
                let mut routes = state.routes.lock().await;
                for r in [&orphan_bb, &persistent_bb, &other_biz_bb, &unrelated_prefix] {
                    routes.insert(r.route_id.clone(), r.clone());
                }
                state
                    .persistent_route_ids
                    .lock()
                    .await
                    .insert(persistent_bb.route_id.clone());
            }

            let server = MockFabricServer::start(Arc::clone(&state)).await;
            let mut cfg = FabricClientConfig::for_socket(&server.socket_path);
            cfg.business_id = "meshharbor-relay".into();
            cfg.display_name = "MeshHarbor Relay".into();
            cfg.auth_token = Some("tok-orphan".into());
            let client = FabricClientHandle::detect_and_connect_with_config(cfg)
                .await
                .unwrap();

            // `list_routes()` directly exposes all 4 pre-existing routes with exact persistent flag.
            let listed = client.list_routes().await.unwrap();
            assert_eq!(listed.len(), 4);
            assert!(
                listed
                    .iter()
                    .any(|r| r.route_id == "mh-bb-persistent-pin" && r.persistent)
            );
            assert!(
                listed
                    .iter()
                    .any(|r| r.route_id == "mh-bb-orphan-old-1234" && !r.persistent)
            );

            // First `reconcile_managed_routes(&["mh-bb-"], [desired])` with empty `tracked_routes`
            // MUST automatically prune `mh-bb-orphan-old-1234` while leaving persistent,
            // other-business, and out-of-prefix routes completely untouched!
            let desired = RegisterRouteRequest::udp(
                "meshharbor-relay",
                "mh-bb-current-active",
                "active-relay",
                "203.0.113.10:3478",
            );
            let rep = client
                .reconcile_managed_routes(&["mh-bb-"], vec![desired.clone()])
                .await
                .unwrap();
            assert_eq!(rep.unregistered, 1, "orphan mh-bb-* route must be pruned");
            assert_eq!(rep.registered, 1, "desired mh-bb-* route must be registered");
            assert_eq!(rep.failed, 0);

            let live_after = state.routes.lock().await;
            assert!(
                !live_after.contains_key("mh-bb-orphan-old-1234"),
                "orphaned non-persistent mh-bb-* route must be deleted from fabricd"
            );
            assert!(live_after.contains_key("mh-bb-current-active"));
            assert!(
                live_after.contains_key("mh-bb-persistent-pin"),
                "persistent route must NOT be pruned"
            );
            assert!(
                live_after.contains_key("mh-bb-other-biz-5678"),
                "other business's route must NOT be pruned"
            );
            assert!(
                live_after.contains_key("mh-exit-unrelated-9999"),
                "out-of-prefix route must NOT be pruned"
            );
            drop(live_after);

            client.shutdown().await;
            server.stop().await;
        }

        #[tokio::test]
        async fn persistent_or_foreign_recreated_routes_are_dropped_from_pending_deletes_and_tracked_routes()
        {
            let state = MockFabricState::new(Some("tok-prot"), 60);
            let server = MockFabricServer::start(Arc::clone(&state)).await;

            let mut cfg = FabricClientConfig::for_socket(&server.socket_path);
            cfg.business_id = "meshharbor-relay".into();
            cfg.display_name = "MeshHarbor Relay".into();
            cfg.auth_token = Some("tok-prot".into());
            let client = FabricClientHandle::detect_and_connect_with_config(cfg)
                .await
                .unwrap();

            // Register three non-persistent routes owned by this business:
            // - `r_pending_persist`: DELETE fails transiently -> queued in `pending_deletes`,
            //   then recreated as `persistent: true` before heartbeat retry.
            // - `r_pending_foreign`: DELETE fails transiently -> queued in `pending_deletes`,
            //   then recreated under a different `business_id` before reconcile.
            // - `r_tracked_persist`: stays in `tracked_routes`, becomes `persistent: true`
            //   in `fabricd`, then omitted from `desired` on reconcile.
            let r_pending_persist = RegisterRouteRequest::udp(
                "meshharbor-relay",
                "mh-bb-pending-persist",
                "node-a",
                "203.0.113.11:3478",
            );
            let r_pending_foreign = RegisterRouteRequest::udp(
                "meshharbor-relay",
                "mh-bb-pending-foreign",
                "node-b",
                "203.0.113.12:3478",
            );
            let r_tracked_persist = RegisterRouteRequest::udp(
                "meshharbor-relay",
                "mh-bb-tracked-persist",
                "node-c",
                "203.0.113.13:3478",
            );
            client
                .reconcile_managed_routes(
                    &["mh-bb-"],
                    vec![
                        r_pending_persist.clone(),
                        r_pending_foreign.clone(),
                        r_tracked_persist.clone(),
                    ],
                )
                .await
                .unwrap();

            // Queue `r_pending_persist` and `r_pending_foreign` in `pending_deletes` via transient DELETE 500.
            state.fail_next_delete.store(true, Ordering::SeqCst);
            assert!(client.unregister_route(&r_pending_persist.route_id).await.is_err());
            state.fail_next_delete.store(true, Ordering::SeqCst);
            assert!(client.unregister_route(&r_pending_foreign.route_id).await.is_err());

            // Now simulate operator/another service recreating those exact route IDs in `fabricd`
            // as persistent or owned by a foreign business!
            {
                let mut persistent_ids = state.persistent_route_ids.lock().await;
                persistent_ids.insert(r_pending_persist.route_id.clone());
                persistent_ids.insert(r_tracked_persist.route_id.clone());
            }
            {
                let mut routes = state.routes.lock().await;
                if let Some(foreign_entry) = routes.get_mut(&r_pending_foreign.route_id) {
                    foreign_entry.business_id = "foreign-service".into();
                }
            }
            state.deleted_route_ids.lock().await.clear();

            // 1. Heartbeat pending-delete retry path MUST revalidate via `GET /v1/routes`,
            //    drop protected IDs from `pending_deletes`, and NEVER send DELETE for them.
            client.heartbeat_once().await.unwrap();
            assert!(
                state.deleted_route_ids.lock().await.is_empty(),
                "heartbeat pending_deletes retry must never delete persistent or foreign routes"
            );
            assert!(client.inner.pending_deletes.lock().await.is_empty());

            // Re-queue `r_pending_foreign` in `pending_deletes` directly to also prove
            // `reconcile_managed_routes` filters both `pending_deletes` AND `tracked_routes`.
            client
                .inner
                .pending_deletes
                .lock()
                .await
                .insert(r_pending_foreign.route_id.clone());

            // 2. Reconcile with empty desired list MUST skip `r_tracked_persist` (from tracked_routes)
            //    and `r_pending_foreign` (from pending_deletes), scrubbing both from local state.
            let rep = client
                .reconcile_managed_routes(&["mh-bb-"], vec![])
                .await
                .unwrap();
            assert_eq!(rep.unregistered, 0);
            assert_eq!(rep.failed, 0);
            assert!(
                state.deleted_route_ids.lock().await.is_empty(),
                "reconcile must never delete persistent or foreign routes from tracked/pending state"
            );
            assert!(client.inner.pending_deletes.lock().await.is_empty());
            assert!(client.tracked_route_ids().await.is_empty());

            // 3. Shutdown must also leave all three protected routes untouched in `fabricd`.
            client.shutdown().await;
            let remaining_routes = state.routes.lock().await;
            assert!(remaining_routes.contains_key(&r_pending_persist.route_id));
            assert!(remaining_routes.contains_key(&r_pending_foreign.route_id));
            assert!(remaining_routes.contains_key(&r_tracked_persist.route_id));
            drop(remaining_routes);

            server.stop().await;
        }

        #[tokio::test]
        async fn transient_list_routes_fails_closed_and_protected_desired_or_missing_is_never_overwritten()
        {
            let state = MockFabricState::new(Some("tok-fc"), 60);
            let server = MockFabricServer::start(Arc::clone(&state)).await;

            let mut cfg = FabricClientConfig::for_socket(&server.socket_path);
            cfg.business_id = "meshharbor-relay".into();
            cfg.display_name = "MeshHarbor Relay".into();
            cfg.auth_token = Some("tok-fc".into());
            let client = FabricClientHandle::detect_and_connect_with_config(cfg)
                .await
                .unwrap();

            let r_stale = RegisterRouteRequest::udp(
                "meshharbor-relay",
                "mh-bb-stale-1",
                "node-a",
                "203.0.113.21:3478",
            );
            let r_colliding = RegisterRouteRequest::udp(
                "meshharbor-relay",
                "mh-bb-collide-2",
                "node-b",
                "203.0.113.22:3478",
            );
            let r_missing = RegisterRouteRequest::udp(
                "meshharbor-relay",
                "mh-bb-missing-3",
                "node-c",
                "203.0.113.23:3478",
            );
            client
                .reconcile_managed_routes(
                    &["mh-bb-"],
                    vec![r_stale.clone(), r_colliding.clone(), r_missing.clone()],
                )
                .await
                .unwrap();

            // Invalidate `r_missing` locally so heartbeat recovery wants to re-register it.
            let missing_listen = client
                .lookup_active_route(&r_missing.route_id)
                .unwrap()
                .local_listen_addr;
            assert!(client.invalidate_live_route_addr(&r_missing.route_id, missing_listen));

            // 1. Transient HTTP 500 on `GET /v1/routes` MUST fail closed:
            //    - `reconcile_managed_routes` defers deletion of `r_stale` into `pending_deletes`
            //      without sending `DELETE /v1/routes/mh-bb-stale-1`.
            //    - `heartbeat_once` defers both pending deletes AND missing-route recovery.
            state
                .list_routes_status_override
                .store(500, Ordering::SeqCst);
            let deletes_before = state.route_delete_calls.load(Ordering::SeqCst);
            let rep_500 = client
                .reconcile_managed_routes(&["mh-bb-"], vec![r_colliding.clone(), r_missing.clone()])
                .await
                .unwrap();
            assert_eq!(rep_500.unregistered, 0);
            assert!(rep_500.failed >= 1);
            assert_eq!(
                state.route_delete_calls.load(Ordering::SeqCst),
                deletes_before,
                "transient 500 on GET /v1/routes must defer DELETE rather than deleting blind"
            );
            assert!(
                client
                    .inner
                    .pending_deletes
                    .lock()
                    .await
                    .contains(&r_stale.route_id)
            );

            let regs_before_hb = state.route_register_calls.load(Ordering::SeqCst);
            client.heartbeat_once().await.unwrap();
            assert_eq!(
                state.route_delete_calls.load(Ordering::SeqCst),
                deletes_before,
                "heartbeat must defer pending deletes on transient GET /v1/routes failure"
            );
            assert_eq!(
                state.route_register_calls.load(Ordering::SeqCst),
                regs_before_hb,
                "heartbeat must defer missing-route recovery on transient GET /v1/routes failure"
            );

            // 2. Now `GET /v1/routes` recovers (200), AND `r_colliding` has become persistent
            //    with an operator target while `r_missing` is owned by a foreign business!
            {
                let mut routes = state.routes.lock().await;
                routes.get_mut(&r_colliding.route_id).unwrap().target_addr =
                    "198.51.100.1:9999".into();
                routes.get_mut(&r_missing.route_id).unwrap().business_id =
                    "foreign-biz".into();
                routes.get_mut(&r_missing.route_id).unwrap().target_addr =
                    "198.51.100.2:9999".into();
            }
            state
                .persistent_route_ids
                .lock()
                .await
                .insert(r_colliding.route_id.clone());
            state.list_routes_status_override.store(0, Ordering::SeqCst);

            // Heartbeat recovery:
            // - Deletes non-protected `r_stale` from `pending_deletes`.
            // - Unconditionally scrubs foreign `r_missing` from `tracked_routes` + `live_routes`
            //   and MUST NOT re-register/overwrite it!
            let regs_before_heal = state.route_register_calls.load(Ordering::SeqCst);
            client.heartbeat_once().await.unwrap();
            assert!(
                !state.routes.lock().await.contains_key(&r_stale.route_id),
                "non-protected pending delete must complete once GET /v1/routes recovers"
            );
            assert_eq!(
                state.route_register_calls.load(Ordering::SeqCst),
                regs_before_heal,
                "heartbeat recovery must never overwrite foreign route in missing set"
            );
            assert!(client.lookup_active_route(&r_missing.route_id).is_none());
            assert!(
                !client
                    .tracked_route_ids()
                    .await
                    .contains(&r_missing.route_id)
            );
            assert_eq!(
                state.routes.lock().await[&r_missing.route_id].target_addr,
                "198.51.100.2:9999"
            );

            // Reconcile where `r_colliding` (now persistent!) IS STILL IN `desired`:
            // - Unconditionally scrubs `r_colliding` from `tracked_routes`, `live_routes`,
            //   and `pending_deletes`, and skips registering/overwriting it!
            let mut desired_overwrite = r_colliding.clone();
            desired_overwrite.target_addr = "203.0.113.250:3478".into();
            let regs_before_rec = state.route_register_calls.load(Ordering::SeqCst);
            let rep_prot = client
                .reconcile_managed_routes(&["mh-bb-"], vec![desired_overwrite])
                .await
                .unwrap();
            assert_eq!(rep_prot.registered, 0);
            assert_eq!(rep_prot.updated, 0);
            assert_eq!(rep_prot.failed, 1);
            assert_eq!(
                state.route_register_calls.load(Ordering::SeqCst),
                regs_before_rec,
                "reconcile must never overwrite a persistent route even if present in desired"
            );
            assert!(client.lookup_active_route(&r_colliding.route_id).is_none());
            assert!(
                !client
                    .tracked_route_ids()
                    .await
                    .contains(&r_colliding.route_id)
            );
            assert_eq!(
                state.routes.lock().await[&r_colliding.route_id].target_addr,
                "198.51.100.1:9999"
            );

            // 3. Explicit legacy HTTP 404 on `GET /v1/routes` falls back cleanly to local diff
            //    and deletes tracked stale routes.
            let r_legacy = RegisterRouteRequest::udp(
                "meshharbor-relay",
                "mh-bb-legacy-4",
                "node-d",
                "203.0.113.24:3478",
            );
            state
                .list_routes_status_override
                .store(404, Ordering::SeqCst);
            let rep_leg_add = client
                .reconcile_managed_routes(&["mh-bb-"], vec![r_legacy.clone()])
                .await
                .unwrap();
            assert_eq!(rep_leg_add.registered, 1);
            let rep_leg_del = client
                .reconcile_managed_routes(&["mh-bb-"], vec![])
                .await
                .unwrap();
            assert_eq!(rep_leg_del.unregistered, 1);
            assert!(!state.routes.lock().await.contains_key(&r_legacy.route_id));

            client.shutdown().await;
            server.stop().await;
        }

        #[tokio::test]
        async fn wg_interface_and_peer_crud_and_stats_roundtrip_over_uds() {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio::net::UnixListener;

            let tmp = tempfile::tempdir().unwrap();
            let sock = tmp.path().join("fabricd-wg.sock");
            let listener = UnixListener::bind(&sock).unwrap();

            let seen_iface = Arc::new(tokio::sync::Mutex::new(None::<UpsertWgInterfaceRequest>));
            let seen_peer = Arc::new(tokio::sync::Mutex::new(None::<UpsertWgPeerRequest>));
            let deleted_peer = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let deleted_iface = Arc::new(std::sync::atomic::AtomicBool::new(false));

            let seen_iface_c = Arc::clone(&seen_iface);
            let seen_peer_c = Arc::clone(&seen_peer);
            let deleted_peer_c = Arc::clone(&deleted_peer);
            let deleted_iface_c = Arc::clone(&deleted_iface);

            let srv = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let seen_iface_c = Arc::clone(&seen_iface_c);
                    let seen_peer_c = Arc::clone(&seen_peer_c);
                    let deleted_peer_c = Arc::clone(&deleted_peer_c);
                    let deleted_iface_c = Arc::clone(&deleted_iface_c);
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        let header_end = loop {
                            let Ok(n) = stream.read(&mut chunk).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                        };
                        let head = std::str::from_utf8(&buf[..header_end]).unwrap();
                        let mut lines = head.split("\r\n");
                        let req_line = lines.next().unwrap();
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap().to_owned();
                        let path = parts.next().unwrap().to_owned();
                        let mut content_len = 0usize;
                        for line in lines {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                        let mut body = buf[header_end + 4..].to_vec();
                        while body.len() < content_len {
                            let Ok(n) = stream.read(&mut chunk).await else {
                                return;
                            };
                            if n == 0 {
                                break;
                            }
                            body.extend_from_slice(&chunk[..n]);
                        }
                        body.truncate(content_len);

                        let (status, resp_body) = match (method.as_str(), path.as_str()) {
                            ("GET", "/v1/health") => (
                                "200 OK",
                                serde_json::to_vec(&HealthResponse {
                                    status: "ok".into(),
                                    node_id: "hyonix-hk".into(),
                                    version: "0.9.0".into(),
                                    protocol: PROTOCOL_VERSION.into(),
                                    kernel_fastpath: true,
                                    dataplane_name: "linux-kernel-wg".into(),
                                    capabilities: DataplaneCapabilityStatus {
                                        kernel_wireguard: true,
                                        ..Default::default()
                                    },
                                    active_businesses: 0,
                                    active_routes: 0,
                                })
                                .unwrap(),
                            ),
                            ("POST", "/v1/businesses/register") => (
                                "200 OK",
                                serde_json::to_vec(&RegisterBusinessResponse {
                                    lease_id: "lease-wg-1".into(),
                                    ttl_secs: 60,
                                })
                                .unwrap(),
                            ),
                            ("PUT", "/v1/wg/interfaces/mh-kwg0") => {
                                let req: UpsertWgInterfaceRequest =
                                    serde_json::from_slice(&body).unwrap();
                                *seen_iface_c.lock().await = Some(req.clone());
                                (
                                    "200 OK",
                                    serde_json::to_vec(&WgInterfaceStatusResponse {
                                        interface_id: "mh-kwg0".into(),
                                        business_id: req.business_id,
                                        ifname: req.ifname,
                                        listen_port: req.listen_port,
                                        mtu: req.mtu,
                                        addresses: req.addresses,
                                        desired_generation: req.generation,
                                        observed_generation: req.generation,
                                        condition: "ready".into(),
                                        last_error: None,
                                        routes_installed: usize::from(req.install_routes),
                                        hard_stopped: false,
                                        peers: Vec::new(),
                                    })
                                    .unwrap(),
                                )
                            }
                            ("PUT", "/v1/wg/interfaces/mh-kwg0/peers/peer-la") => {
                                let req: UpsertWgPeerRequest =
                                    serde_json::from_slice(&body).unwrap();
                                *seen_peer_c.lock().await = Some(req.clone());
                                (
                                    "200 OK",
                                    serde_json::to_vec(&WgInterfaceStatusResponse {
                                        interface_id: "mh-kwg0".into(),
                                        business_id: req.business_id,
                                        ifname: "mh-kwg0".into(),
                                        listen_port: Some(51822),
                                        mtu: Some(1420),
                                        addresses: vec!["100.126.0.7/32".into()],
                                        desired_generation: 1,
                                        observed_generation: 1,
                                        condition: "ready".into(),
                                        last_error: None,
                                        routes_installed: 1,
                                        hard_stopped: false,
                                        peers: vec![WgPeerStatsView {
                                            peer_id: "peer-la".into(),
                                            public_key: req.public_key,
                                            endpoint: req.endpoint,
                                            allowed_ips: req.allowed_ips,
                                            last_handshake_unix: Some(1_760_000_000),
                                            rx_bytes: 1234,
                                            tx_bytes: 5678,
                                            keepalive_secs: req.keepalive_secs,
                                        }],
                                    })
                                    .unwrap(),
                                )
                            }
                            ("GET", "/v1/wg/interfaces/mh-kwg0/stats") => (
                                "200 OK",
                                serde_json::to_vec(&WgInterfaceStatusResponse {
                                    interface_id: "mh-kwg0".into(),
                                    business_id: "meshharbor-kwg".into(),
                                    ifname: "mh-kwg0".into(),
                                    listen_port: Some(51822),
                                    mtu: Some(1420),
                                    addresses: vec!["100.126.0.7/32".into()],
                                    desired_generation: 1,
                                    observed_generation: 1,
                                    condition: "ready".into(),
                                    last_error: None,
                                    routes_installed: 1,
                                    hard_stopped: false,
                                    peers: vec![WgPeerStatsView {
                                        peer_id: "peer-la".into(),
                                        public_key: "PUBKEY".into(),
                                        endpoint: Some("203.0.113.20:51822".into()),
                                        allowed_ips: vec!["100.126.0.8/32".into()],
                                        last_handshake_unix: Some(1_760_000_000),
                                        rx_bytes: 4096,
                                        tx_bytes: 8192,
                                        keepalive_secs: Some(25),
                                    }],
                                })
                                .unwrap(),
                            ),
                            ("DELETE", "/v1/wg/interfaces/mh-kwg0/peers/peer-la") => {
                                deleted_peer_c.store(true, std::sync::atomic::Ordering::SeqCst);
                                (
                                    "200 OK",
                                    serde_json::to_vec(&DeleteResourceResponse {
                                        resource_id: "peer-la".into(),
                                        removed: true,
                                    })
                                    .unwrap(),
                                )
                            }
                            ("DELETE", "/v1/wg/interfaces/mh-kwg0") => {
                                deleted_iface_c.store(true, std::sync::atomic::Ordering::SeqCst);
                                (
                                    "200 OK",
                                    serde_json::to_vec(&DeleteResourceResponse {
                                        resource_id: "mh-kwg0".into(),
                                        removed: true,
                                    })
                                    .unwrap(),
                                )
                            }
                            _ => (
                                "404 Not Found",
                                serde_json::to_vec(&ApiErrorResponse {
                                    code: "not_found".into(),
                                    error: format!("unexpected {method} {path}"),
                                })
                                .unwrap(),
                            ),
                        };

                        let header = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_body.len()
                        );
                        let _ = stream.write_all(header.as_bytes()).await;
                        let _ = stream.write_all(&resp_body).await;
                    });
                }
            });

            let mut cfg = FabricClientConfig::for_socket(&sock);
            cfg.business_id = "meshharbor-kwg".into();
            let client = FabricClientHandle::detect_and_connect_with_config(cfg)
                .await
                .expect("connected to mock fabricd");
            assert!(client.health().capabilities.kernel_wireguard);

            let iface_resp = client
                .upsert_wg_interface(
                    "mh-kwg0",
                    UpsertWgInterfaceRequest {
                        business_id: String::new(),
                        ifname: "mh-kwg0".into(),
                        private_key_file: Some("/var/lib/meshharbor/kwg.key".into()),
                        addresses: vec!["100.126.0.7/32".into()],
                        mtu: Some(1420),
                        listen_port: Some(51822),
                        fwmark: None,
                        generation: 1,
                        install_routes: true,
                        route_src: Some("100.126.0.7".into()),
                        l3_forward: true,
                    },
                )
                .await
                .unwrap();
            assert_eq!(iface_resp.condition, "ready");
            assert_eq!(iface_resp.routes_installed, 1);
            assert!(!iface_resp.hard_stopped);
            let sent_iface = seen_iface.lock().await.clone().unwrap();
            assert_eq!(sent_iface.business_id, "meshharbor-kwg");
            assert!(sent_iface.install_routes);
            assert_eq!(sent_iface.route_src.as_deref(), Some("100.126.0.7"));
            assert!(sent_iface.l3_forward);

            let peer_resp = client
                .upsert_wg_peer(
                    "mh-kwg0",
                    "peer-la",
                    UpsertWgPeerRequest {
                        business_id: String::new(),
                        public_key: "PUBKEY".into(),
                        preshared_key_file: None,
                        endpoint: Some("203.0.113.20:51822".into()),
                        allowed_ips: vec!["100.126.0.8/32".into()],
                        keepalive_secs: Some(25),
                        eligible_link: None,
                        target_node_id: Some("hyonix-la".into()),
                        operator_override: false,
                    },
                )
                .await
                .unwrap();
            assert_eq!(peer_resp.peers.len(), 1);
            let sent_peer = seen_peer.lock().await.clone().unwrap();
            assert_eq!(sent_peer.target_node_id.as_deref(), Some("hyonix-la"));
            assert!(!sent_peer.operator_override);

            let stats = client.get_wg_interface_stats("mh-kwg0").await.unwrap();
            assert_eq!(stats.condition, "ready");
            assert_eq!(stats.routes_installed, 1);
            assert_eq!(stats.peers[0].rx_bytes, 4096);

            let del_p = client.delete_wg_peer("mh-kwg0", "peer-la").await.unwrap();
            assert!(del_p.removed);
            assert!(deleted_peer.load(std::sync::atomic::Ordering::SeqCst));

            let del_i = client.delete_wg_interface("mh-kwg0").await.unwrap();
            assert!(del_i.removed);
            assert!(deleted_iface.load(std::sync::atomic::Ordering::SeqCst));

            // Invalid resource IDs are rejected before touching the socket.
            assert!(matches!(
                client.get_wg_interface_stats("../bad").await,
                Err(FabricClientError::InvalidRouteId(_))
            ));

            client.shutdown().await;
            srv.abort();
        }

        #[tokio::test]
        async fn reconcile_evicts_cached_route_absent_from_live_list_and_reregisters() {
            let tmp = tempfile::tempdir().unwrap();
            let sock = tmp.path().join("fabricd-reconcile-evict.sock");
            let listener = UnixListener::bind(&sock).unwrap();

            let live_routes: Arc<tokio::sync::Mutex<Vec<ListedFabricRoute>>> =
                Arc::new(tokio::sync::Mutex::new(Vec::new()));
            let register_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let live_c = Arc::clone(&live_routes);
            let reg_c = Arc::clone(&register_calls);

            let srv = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let live_c = Arc::clone(&live_c);
                    let reg_c = Arc::clone(&reg_c);
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        let header_end = loop {
                            let Ok(n) = stream.read(&mut chunk).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                        };
                        let head = std::str::from_utf8(&buf[..header_end]).unwrap();
                        let mut lines = head.split("\r\n");
                        let mut parts = lines.next().unwrap().split_whitespace();
                        let method = parts.next().unwrap().to_owned();
                        let path = parts.next().unwrap().to_owned();
                        let mut content_len = 0usize;
                        for line in lines {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                        let mut body = buf[header_end + 4..].to_vec();
                        while body.len() < content_len {
                            let Ok(n) = stream.read(&mut chunk).await else {
                                return;
                            };
                            if n == 0 {
                                break;
                            }
                            body.extend_from_slice(&chunk[..n]);
                        }
                        body.truncate(content_len);

                        let (status, resp_body) = match (method.as_str(), path.as_str()) {
                            ("GET", "/v1/health") => (
                                "200 OK",
                                serde_json::to_vec(&HealthResponse {
                                    status: "ok".into(),
                                    node_id: "po0-hk".into(),
                                    version: "0.9.0".into(),
                                    protocol: PROTOCOL_VERSION.into(),
                                    kernel_fastpath: true,
                                    dataplane_name: "linux-kernel-wg".into(),
                                    capabilities: DataplaneCapabilityStatus {
                                        kernel_wireguard: true,
                                        ..Default::default()
                                    },
                                    active_businesses: 1,
                                    active_routes: 0,
                                })
                                .unwrap(),
                            ),
                            ("POST", "/v1/businesses/register") => (
                                "200 OK",
                                serde_json::to_vec(&RegisterBusinessResponse {
                                    lease_id: "lease-evict".into(),
                                    ttl_secs: 60,
                                })
                                .unwrap(),
                            ),
                            ("POST", "/v1/businesses/unregister") => {
                                ("200 OK", br#"{"ok":true}"#.to_vec())
                            }
                            ("GET", "/v1/routes") => {
                                let routes = live_c.lock().await.clone();
                                ("200 OK", serde_json::to_vec(&routes).unwrap())
                            }
                            ("POST", "/v1/routes/register") => {
                                let req: RegisterRouteRequest =
                                    serde_json::from_slice(&body).unwrap();
                                let count = reg_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                                let port = 41000u16 + count as u16;
                                let mut routes = live_c.lock().await;
                                routes.retain(|r| r.route_id != req.route_id);
                                routes.push(ListedFabricRoute {
                                    route_id: req.route_id.clone(),
                                    business_id: req.business_id.clone(),
                                    protocol: req.protocol,
                                    target_node_id: req.target_node_id.clone(),
                                    target_addr: req.target_addr.clone(),
                                    local_listen_addr: Some(SocketAddr::new(
                                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                                        port,
                                    )),
                                    kernel_fastpath: true,
                                    persistent: false,
                                    effective_chain: Vec::new(),
                                    dataplane_mode: None,
                                });
                                (
                                    "200 OK",
                                    serde_json::to_vec(&RegisterRouteResponse {
                                        route_id: req.route_id,
                                        local_listen_addr: SocketAddr::new(
                                            IpAddr::V4(Ipv4Addr::LOCALHOST),
                                            port,
                                        ),
                                        next_hop_addr: "203.0.113.50:443".into(),
                                        effective_chain: vec!["po0-hk".into(), "ruvds-fra".into()],
                                        kernel_fastpath: true,
                                        direction: req.link_direction,
                                        scope: req.network_scope,
                                    })
                                    .unwrap(),
                                )
                            }
                            ("DELETE", p) if p.starts_with("/v1/routes/") => {
                                let rid = p.trim_start_matches("/v1/routes/").to_owned();
                                live_c.lock().await.retain(|r| r.route_id != rid);
                                (
                                    "200 OK",
                                    serde_json::to_vec(&UnregisterRouteResponse {
                                        route_id: rid,
                                        removed: true,
                                    })
                                    .unwrap(),
                                )
                            }
                            _ => (
                                "404 Not Found",
                                br#"{"code":"not_found","error":"unhandled"}"#.to_vec(),
                            ),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.write_all(&resp_body).await;
                        let _ = stream.shutdown().await;
                    });
                }
            });

            let mut cfg = FabricClientConfig::for_socket(&sock);
            cfg.business_id = "meshharbor-kwg".into();
            let client = FabricClientHandle::detect_and_connect_with_config(cfg)
                .await
                .expect("connect to mock fabricd");

            let req = RegisterRouteRequest::udp(
                "meshharbor-kwg",
                "mh-kwg-bb-peer1",
                "ruvds-fra",
                "198.51.100.20:51822",
            );
            let r1 = client
                .reconcile_managed_routes(&["mh-kwg-bb-"], vec![req.clone()])
                .await
                .unwrap();
            assert_eq!(r1.registered, 1);
            let first_addr = client
                .lookup_active_route("mh-kwg-bb-peer1")
                .unwrap()
                .local_listen_addr;
            assert_eq!(first_addr.port(), 41001);

            // Simulate `fabricd` dropping the route silently while the business lease stays valid.
            live_routes.lock().await.clear();

            // Next reconcile MUST detect omission from `GET /v1/routes`, evict stale cache,
            // and immediately re-register on the fresh port instead of reporting `kept == 1`!
            let r2 = client
                .reconcile_managed_routes(&["mh-kwg-bb-"], vec![req])
                .await
                .unwrap();
            assert_eq!(r2.kept, 0);
            assert_eq!(r2.updated, 1);
            assert_eq!(register_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
            let second_addr = client
                .lookup_active_route("mh-kwg-bb-peer1")
                .unwrap()
                .local_listen_addr;
            assert_eq!(second_addr.port(), 41002);

            client.shutdown().await;
            srv.abort();
        }

        #[tokio::test]
        async fn recovery_adopts_existing_live_route_without_rotating_ephemeral_port() {
            use std::net::{IpAddr, Ipv4Addr};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio::net::UnixListener;

            let tmp = tempfile::tempdir().unwrap();
            let sock = tmp.path().join("fabricd-adopt.sock");
            let listener = UnixListener::bind(&sock).unwrap();

            let register_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let live_routes: Arc<tokio::sync::Mutex<Vec<ListedFabricRoute>>> =
                Arc::new(tokio::sync::Mutex::new(Vec::new()));
            let reg_c = Arc::clone(&register_calls);
            let live_c = Arc::clone(&live_routes);

            let srv = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let reg_c = Arc::clone(&reg_c);
                    let live_c = Arc::clone(&live_c);
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        let header_end = loop {
                            let Ok(n) = stream.read(&mut chunk).await else { return };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        };
                        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                        let mut lines = head.lines();
                        let req_line = lines.next().unwrap_or("");
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");
                        let clen: usize = lines
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let mut body = buf[header_end..].to_vec();
                        while body.len() < clen {
                            let Ok(n) = stream.read(&mut chunk).await else { return };
                            if n == 0 {
                                break;
                            }
                            body.extend_from_slice(&chunk[..n]);
                        }
                        let (status, resp_body) = match (method, path) {
                            ("GET", "/v1/health") => (
                                "200 OK",
                                serde_json::to_vec(&HealthResponse {
                                    status: "ok".into(),
                                    node_id: "po0-gz".into(),
                                    version: "0.3.0".into(),
                                    protocol: PROTOCOL_VERSION.into(),
                                    kernel_fastpath: true,
                                    dataplane_name: "linux-udp-batch".into(),
                                    capabilities: Default::default(),
                                    active_businesses: 1,
                                    active_routes: live_c.lock().await.len(),
                                })
                                .unwrap(),
                            ),
                            ("POST", "/v1/businesses/register") => (
                                "200 OK",
                                serde_json::to_vec(&RegisterBusinessResponse {
                                    lease_id: "lease-adopt-1".into(),
                                    ttl_secs: 60,
                                })
                                .unwrap(),
                            ),
                            ("POST", "/v1/businesses/heartbeat") => (
                                "200 OK",
                                serde_json::to_vec(&HeartbeatResponse {
                                    lease_id: "lease-adopt-1".into(),
                                    ttl_secs: 60,
                                    active_routes: live_c.lock().await.len(),
                                })
                                .unwrap(),
                            ),
                            ("POST", "/v1/businesses/unregister") => {
                                ("200 OK", br#"{"ok":true}"#.to_vec())
                            }
                            ("GET", "/v1/routes") => {
                                let routes = live_c.lock().await.clone();
                                (
                                    "200 OK",
                                    serde_json::to_vec(&ListRoutesResponse { routes }).unwrap(),
                                )
                            }
                            ("POST", "/v1/routes/register") => {
                                let req: RegisterRouteRequest =
                                    serde_json::from_slice(&body).unwrap();
                                let count =
                                    reg_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                                let port = 43000u16 + count as u16;
                                let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
                                let mut routes = live_c.lock().await;
                                routes.retain(|r| r.route_id != req.route_id);
                                routes.push(ListedFabricRoute {
                                    route_id: req.route_id.clone(),
                                    business_id: req.business_id.clone(),
                                    protocol: req.protocol,
                                    target_node_id: req.target_node_id.clone(),
                                    target_addr: req.target_addr.clone(),
                                    local_listen_addr: Some(addr),
                                    kernel_fastpath: true,
                                    persistent: false,
                                    effective_chain: Vec::new(),
                                    dataplane_mode: None,
                                });
                                (
                                    "200 OK",
                                    serde_json::to_vec(&RegisterRouteResponse {
                                        route_id: req.route_id,
                                        local_listen_addr: addr,
                                        next_hop_addr: "203.0.113.50:3478".into(),
                                        effective_chain: vec!["po0-gz".into(), "po0-hk".into()],
                                        kernel_fastpath: true,
                                        direction: req.link_direction,
                                        scope: req.network_scope,
                                    })
                                    .unwrap(),
                                )
                            }
                            ("DELETE", _) => ("200 OK", br#"{"route_id":"x","removed":true}"#.to_vec()),
                            _ => ("404 Not Found", br#"{"code":"not_found","error":"nope"}"#.to_vec()),
                        };
                        let hdr = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_body.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(&resp_body).await;
                    });
                }
            });

            let mut cfg = FabricClientConfig::for_socket(&sock);
            cfg.business_id = "meshharbor-relay".into();
            cfg.display_name = "MeshHarbor Relay".into();
            let client = FabricClientHandle::detect_and_connect_with_config(cfg)
                .await
                .expect("connect to mock fabricd");
            client.ensure_registered().await.unwrap();

            let req = RegisterRouteRequest::udp(
                "meshharbor-relay",
                "mh-bb-shared1",
                "meshharbor-backbone",
                "10.99.0.2:3478",
            );
            client
                .reconcile_managed_routes(&["mh-bb-"], vec![req.clone()])
                .await
                .unwrap();
            let orig_addr = client
                .lookup_active_route("mh-bb-shared1")
                .unwrap()
                .local_listen_addr;
            assert_eq!(orig_addr.port(), 43001);
            assert_eq!(register_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

            // Simulate cache invalidation while `fabricd` STILL holds the live route on port 43001.
            assert!(client.invalidate_live_route_addr("mh-bb-shared1", orig_addr));
            assert!(client.lookup_active_route("mh-bb-shared1").is_none());

            // Heartbeat healing MUST adopt the existing live bind_addr from `GET /v1/routes`
            // with ZERO `POST /v1/routes/register` calls (preserving port 43001 for siblings!).
            client.heartbeat_once().await.unwrap();
            assert_eq!(
                client
                    .lookup_active_route("mh-bb-shared1")
                    .map(|r| r.local_listen_addr),
                Some(orig_addr),
                "heartbeat healing must adopt existing live bind_addr"
            );
            assert_eq!(
                register_calls.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "heartbeat healing must NOT re-register / rotate live route"
            );

            // Same check for `reconcile_managed_routes`: evict local cache again, reconcile
            // must adopt the existing live route without rotating its ephemeral port!
            assert!(client.invalidate_live_route_addr("mh-bb-shared1", orig_addr));
            let r = client
                .reconcile_managed_routes(&["mh-bb-"], vec![req])
                .await
                .unwrap();
            assert_eq!(r.kept, 1);
            assert_eq!(r.registered, 0);
            assert_eq!(r.updated, 0);
            assert_eq!(register_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert_eq!(
                client
                    .lookup_active_route("mh-bb-shared1")
                    .map(|r| r.local_listen_addr),
                Some(orig_addr)
            );

            client.shutdown().await;
            srv.abort();
        }

        /// Regression test for Codex R3-#1:
        /// `GET /v1/routes` omits `egress_if`. If replacing a live route's
        /// `egress_if` fails, subsequent heartbeat healing and reconciliation
        /// MUST NOT adopt the old listed listener as healthy — they must keep
        /// retrying `POST /v1/routes/register` until the new spec is confirmed.
        #[tokio::test]
        async fn failed_egress_if_replacement_is_not_adopted_as_healthy() {
            use std::net::{IpAddr, Ipv4Addr};
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrd};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio::net::UnixListener;

            let tmp = tempfile::tempdir().unwrap();
            let sock = tmp.path().join("fabricd-egress-replace.sock");
            let listener = UnixListener::bind(&sock).unwrap();

            let fail_register = Arc::new(AtomicBool::new(false));
            let register_attempts = Arc::new(AtomicUsize::new(0));
            let confirmed_egress: Arc<tokio::sync::Mutex<Option<String>>> =
                Arc::new(tokio::sync::Mutex::new(None));
            let live_routes: Arc<tokio::sync::Mutex<Vec<ListedFabricRoute>>> =
                Arc::new(tokio::sync::Mutex::new(Vec::new()));

            let fail_c = Arc::clone(&fail_register);
            let att_c = Arc::clone(&register_attempts);
            let eg_c = Arc::clone(&confirmed_egress);
            let live_c = Arc::clone(&live_routes);

            let srv = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let fail_c = Arc::clone(&fail_c);
                    let att_c = Arc::clone(&att_c);
                    let eg_c = Arc::clone(&eg_c);
                    let live_c = Arc::clone(&live_c);
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        let header_end = loop {
                            let Ok(n) = stream.read(&mut chunk).await else { return };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        };
                        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                        let mut lines = head.lines();
                        let req_line = lines.next().unwrap_or("");
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");
                        let clen: usize = lines
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let mut body = buf[header_end..].to_vec();
                        while body.len() < clen {
                            let Ok(n) = stream.read(&mut chunk).await else { return };
                            if n == 0 {
                                break;
                            }
                            body.extend_from_slice(&chunk[..n]);
                        }
                        let (status, resp_body) = match (method, path) {
                            ("GET", "/v1/health") => (
                                "200 OK",
                                serde_json::to_vec(&HealthResponse {
                                    status: "ok".into(),
                                    node_id: "po0-gz".into(),
                                    version: "0.3.0".into(),
                                    protocol: PROTOCOL_VERSION.into(),
                                    kernel_fastpath: true,
                                    dataplane_name: "linux-udp-batch".into(),
                                    capabilities: Default::default(),
                                    active_businesses: 1,
                                    active_routes: live_c.lock().await.len(),
                                })
                                .unwrap(),
                            ),
                            ("POST", "/v1/businesses/register") => (
                                "200 OK",
                                serde_json::to_vec(&RegisterBusinessResponse {
                                    lease_id: "lease-egress-1".into(),
                                    ttl_secs: 60,
                                })
                                .unwrap(),
                            ),
                            ("POST", "/v1/businesses/heartbeat") => (
                                "200 OK",
                                serde_json::to_vec(&HeartbeatResponse {
                                    lease_id: "lease-egress-1".into(),
                                    ttl_secs: 60,
                                    active_routes: live_c.lock().await.len(),
                                })
                                .unwrap(),
                            ),
                            ("POST", "/v1/businesses/unregister") => {
                                ("200 OK", br#"{"ok":true}"#.to_vec())
                            }
                            ("GET", "/v1/routes") => {
                                let routes = live_c.lock().await.clone();
                                (
                                    "200 OK",
                                    serde_json::to_vec(&ListRoutesResponse { routes }).unwrap(),
                                )
                            }
                            ("POST", "/v1/routes/register") => {
                                let req: RegisterRouteRequest =
                                    serde_json::from_slice(&body).unwrap();
                                let n = att_c.fetch_add(1, AtomicOrd::SeqCst) + 1;
                                if fail_c.load(AtomicOrd::SeqCst) {
                                    (
                                        "500 Internal Server Error",
                                        br#"{"code":"internal","error":"injected egress bind failure"}"#
                                            .to_vec(),
                                    )
                                } else {
                                    let port = 43100u16 + n as u16;
                                    let addr =
                                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
                                    *eg_c.lock().await = req.egress_if.clone();
                                    let mut routes = live_c.lock().await;
                                    routes.retain(|r| r.route_id != req.route_id);
                                    routes.push(ListedFabricRoute {
                                        route_id: req.route_id.clone(),
                                        business_id: req.business_id.clone(),
                                        protocol: req.protocol,
                                        target_node_id: req.target_node_id.clone(),
                                        target_addr: req.target_addr.clone(),
                                        local_listen_addr: Some(addr),
                                        kernel_fastpath: true,
                                        persistent: false,
                                        effective_chain: Vec::new(),
                                        dataplane_mode: None,
                                    });
                                    (
                                        "200 OK",
                                        serde_json::to_vec(&RegisterRouteResponse {
                                            route_id: req.route_id,
                                            local_listen_addr: addr,
                                            next_hop_addr: "203.0.113.50:3478".into(),
                                            effective_chain: vec!["po0-gz".into(), "po0-hk".into()],
                                            kernel_fastpath: true,
                                            direction: req.link_direction,
                                            scope: req.network_scope,
                                        })
                                        .unwrap(),
                                    )
                                }
                            }
                            ("DELETE", _) => {
                                ("200 OK", br#"{"route_id":"x","removed":true}"#.to_vec())
                            }
                            _ => (
                                "404 Not Found",
                                br#"{"code":"not_found","error":"nope"}"#.to_vec(),
                            ),
                        };
                        let hdr = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_body.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(&resp_body).await;
                    });
                }
            });

            let mut cfg = FabricClientConfig::for_socket(&sock);
            cfg.business_id = "meshharbor-relay".into();
            cfg.display_name = "MeshHarbor Relay".into();
            let client = FabricClientHandle::detect_and_connect_with_config(cfg)
                .await
                .expect("connect to mock fabricd");
            client.ensure_registered().await.unwrap();

            let mut req_eth0 = RegisterRouteRequest::udp(
                "meshharbor-relay",
                "mh-bb-egress1",
                "meshharbor-backbone",
                "10.99.0.2:3478",
            );
            req_eth0.egress_if = Some("eth0".into());
            client
                .reconcile_managed_routes(&["mh-bb-"], vec![req_eth0.clone()])
                .await
                .unwrap();
            let eth0_addr = client
                .lookup_active_route("mh-bb-egress1")
                .unwrap()
                .local_listen_addr;
            assert_eq!(eth0_addr.port(), 43101);
            assert_eq!(confirmed_egress.lock().await.as_deref(), Some("eth0"));

            // Inject register failure and request replacement to `egress_if = "eth1"`.
            fail_register.store(true, AtomicOrd::SeqCst);
            let mut req_eth1 = req_eth0.clone();
            req_eth1.egress_if = Some("eth1".into());
            let r1 = client
                .reconcile_managed_routes(&["mh-bb-"], vec![req_eth1.clone()])
                .await
                .unwrap();
            assert_eq!(r1.failed, 1);
            assert!(
                client.lookup_active_route("mh-bb-egress1").is_none(),
                "failed replacement must evict old live route"
            );

            // Heartbeat healing MUST NOT adopt the old eth0 listener from GET /v1/routes!
            client.heartbeat_once().await.unwrap();
            assert!(
                client.lookup_active_route("mh-bb-egress1").is_none(),
                "heartbeat healing must refuse adopting unconfirmed eth0 listener for eth1 spec"
            );
            assert!(
                register_attempts.load(AtomicOrd::SeqCst) >= 3,
                "heartbeat healing must retry POST /v1/routes/register for unconfirmed replacement"
            );

            // Reconcile while still failing must ALSO refuse adopting the old eth0 listener.
            let r2 = client
                .reconcile_managed_routes(&["mh-bb-"], vec![req_eth1.clone()])
                .await
                .unwrap();
            assert_eq!(r2.kept, 0);
            assert_eq!(r2.failed, 1);
            assert!(client.lookup_active_route("mh-bb-egress1").is_none());

            // Once fabricd accepts the replacement, reconcile installs and confirms `eth1`.
            fail_register.store(false, AtomicOrd::SeqCst);
            let r3 = client
                .reconcile_managed_routes(&["mh-bb-"], vec![req_eth1])
                .await
                .unwrap();
            assert_eq!(r3.updated, 1);
            assert_eq!(r3.failed, 0);
            assert_eq!(confirmed_egress.lock().await.as_deref(), Some("eth1"));
            assert_ne!(
                client
                    .lookup_active_route("mh-bb-egress1")
                    .unwrap()
                    .local_listen_addr,
                eth0_addr
            );

            client.shutdown().await;
            srv.abort();
        }

        /// Regression test for Codex R3-#2:
        /// 1. Concurrent local invalidation arriving AFTER Step 1's adoption scan
        ///    (e.g. while Step 1 deletes a stale sibling) MUST be re-adopted from
        ///    Step 1's `GET /v1/routes` listing right before `POST /v1/routes/register`
        ///    so the healthy shared listener is NOT rotated.
        /// 2. When `GET /v1/routes` fails transiently (`TransientFailure`),
        ///    reconciliation MUST defer re-registering an unchanged confirmed route
        ///    instead of blindly rotating its live listener port.
        #[tokio::test]
        async fn reconcile_adopts_concurrently_invalidated_route_and_defers_on_inconclusive_list_routes()
        {
            use std::net::{IpAddr, Ipv4Addr};
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrd};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio::net::UnixListener;

            let tmp = tempfile::tempdir().unwrap();
            let sock = tmp.path().join("fabricd-r3-race.sock");
            let listener = UnixListener::bind(&sock).unwrap();

            let register_calls = Arc::new(AtomicUsize::new(0));
            let fail_list_routes = Arc::new(AtomicBool::new(false));
            let live_routes: Arc<tokio::sync::Mutex<Vec<ListedFabricRoute>>> =
                Arc::new(tokio::sync::Mutex::new(Vec::new()));
            let delete_started = Arc::new(tokio::sync::Notify::new());
            let delete_release = Arc::new(tokio::sync::Notify::new());

            let reg_c = Arc::clone(&register_calls);
            let fl_c = Arc::clone(&fail_list_routes);
            let live_c = Arc::clone(&live_routes);
            let ds_c = Arc::clone(&delete_started);
            let dr_c = Arc::clone(&delete_release);

            let srv = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let reg_c = Arc::clone(&reg_c);
                    let fl_c = Arc::clone(&fl_c);
                    let live_c = Arc::clone(&live_c);
                    let ds_c = Arc::clone(&ds_c);
                    let dr_c = Arc::clone(&dr_c);
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        let header_end = loop {
                            let Ok(n) = stream.read(&mut chunk).await else { return };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        };
                        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                        let mut lines = head.lines();
                        let req_line = lines.next().unwrap_or("");
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");
                        let clen: usize = lines
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let mut body = buf[header_end..].to_vec();
                        while body.len() < clen {
                            let Ok(n) = stream.read(&mut chunk).await else { return };
                            if n == 0 {
                                break;
                            }
                            body.extend_from_slice(&chunk[..n]);
                        }
                        let (status, resp_body) = match (method, path) {
                            ("GET", "/v1/health") => (
                                "200 OK",
                                serde_json::to_vec(&HealthResponse {
                                    status: "ok".into(),
                                    node_id: "po0-gz".into(),
                                    version: "0.3.0".into(),
                                    protocol: PROTOCOL_VERSION.into(),
                                    kernel_fastpath: true,
                                    dataplane_name: "linux-udp-batch".into(),
                                    capabilities: Default::default(),
                                    active_businesses: 1,
                                    active_routes: live_c.lock().await.len(),
                                })
                                .unwrap(),
                            ),
                            ("POST", "/v1/businesses/register") => (
                                "200 OK",
                                serde_json::to_vec(&RegisterBusinessResponse {
                                    lease_id: "lease-race-1".into(),
                                    ttl_secs: 60,
                                })
                                .unwrap(),
                            ),
                            ("POST", "/v1/businesses/unregister") => {
                                ("200 OK", br#"{"ok":true}"#.to_vec())
                            }
                            ("GET", "/v1/routes") => {
                                if fl_c.load(AtomicOrd::SeqCst) {
                                    (
                                        "500 Internal Server Error",
                                        br#"{"code":"busy","error":"transient list failure"}"#
                                            .to_vec(),
                                    )
                                } else {
                                    let routes = live_c.lock().await.clone();
                                    (
                                        "200 OK",
                                        serde_json::to_vec(&ListRoutesResponse { routes }).unwrap(),
                                    )
                                }
                            }
                            ("POST", "/v1/routes/register") => {
                                let req: RegisterRouteRequest =
                                    serde_json::from_slice(&body).unwrap();
                                let count = reg_c.fetch_add(1, AtomicOrd::SeqCst) + 1;
                                let port = 43200u16 + count as u16;
                                let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
                                let mut routes = live_c.lock().await;
                                routes.retain(|r| r.route_id != req.route_id);
                                routes.push(ListedFabricRoute {
                                    route_id: req.route_id.clone(),
                                    business_id: req.business_id.clone(),
                                    protocol: req.protocol,
                                    target_node_id: req.target_node_id.clone(),
                                    target_addr: req.target_addr.clone(),
                                    local_listen_addr: Some(addr),
                                    kernel_fastpath: true,
                                    persistent: false,
                                    effective_chain: Vec::new(),
                                    dataplane_mode: None,
                                });
                                (
                                    "200 OK",
                                    serde_json::to_vec(&RegisterRouteResponse {
                                        route_id: req.route_id,
                                        local_listen_addr: addr,
                                        next_hop_addr: "203.0.113.50:3478".into(),
                                        effective_chain: vec!["po0-gz".into(), "po0-hk".into()],
                                        kernel_fastpath: true,
                                        direction: req.link_direction,
                                        scope: req.network_scope,
                                    })
                                    .unwrap(),
                                )
                            }
                            ("DELETE", p) if p.ends_with("/mh-bb-stale") => {
                                ds_c.notify_one();
                                dr_c.notified().await;
                                live_c.lock().await.retain(|r| r.route_id != "mh-bb-stale");
                                (
                                    "200 OK",
                                    br#"{"route_id":"mh-bb-stale","removed":true}"#.to_vec(),
                                )
                            }
                            ("DELETE", _) => {
                                ("200 OK", br#"{"route_id":"x","removed":true}"#.to_vec())
                            }
                            _ => (
                                "404 Not Found",
                                br#"{"code":"not_found","error":"nope"}"#.to_vec(),
                            ),
                        };
                        let hdr = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_body.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(&resp_body).await;
                    });
                }
            });

            let mut cfg = FabricClientConfig::for_socket(&sock);
            cfg.business_id = "meshharbor-relay".into();
            cfg.display_name = "MeshHarbor Relay".into();
            let client = FabricClientHandle::detect_and_connect_with_config(cfg)
                .await
                .expect("connect to mock fabricd");
            client.ensure_registered().await.unwrap();

            let keep_req = RegisterRouteRequest::udp(
                "meshharbor-relay",
                "mh-bb-keep",
                "meshharbor-backbone",
                "10.99.0.2:3478",
            );
            let stale_req = RegisterRouteRequest::udp(
                "meshharbor-relay",
                "mh-bb-stale",
                "meshharbor-backbone",
                "10.99.0.3:3478",
            );
            client
                .reconcile_managed_routes(&["mh-bb-"], vec![keep_req.clone(), stale_req])
                .await
                .unwrap();
            let keep_addr = client
                .lookup_active_route("mh-bb-keep")
                .unwrap()
                .local_listen_addr;
            assert_eq!(register_calls.load(AtomicOrd::SeqCst), 2);

            // Part 1: Trigger concurrent invalidation of `mh-bb-keep` AFTER Step 1's
            // `GET /v1/routes` adoption scan (while Step 1 is paused inside DELETE).
            let client_for_reconcile = client.clone();
            let keep_for_reconcile = keep_req.clone();
            let reconcile_task = tokio::spawn(async move {
                client_for_reconcile
                    .reconcile_managed_routes(&["mh-bb-"], vec![keep_for_reconcile])
                    .await
                    .unwrap()
            });
            delete_started.notified().await;
            assert!(client.invalidate_live_route_addr("mh-bb-keep", keep_addr));
            assert!(client.lookup_active_route("mh-bb-keep").is_none());
            delete_release.notify_one();

            let r1 = reconcile_task.await.unwrap();
            assert_eq!(r1.kept, 1, "Step 2 must re-adopt from Step 1's live listing");
            assert_eq!(r1.updated, 0);
            assert_eq!(r1.registered, 0);
            assert_eq!(
                register_calls.load(AtomicOrd::SeqCst),
                2,
                "concurrent invalidation must NOT rotate healthy shared listener"
            );
            assert_eq!(
                client
                    .lookup_active_route("mh-bb-keep")
                    .map(|r| r.local_listen_addr),
                Some(keep_addr)
            );

            // Part 2: Invalidate locally while `GET /v1/routes` fails transiently ->
            // reconcile MUST defer re-registration instead of blindly rotating port.
            assert!(client.invalidate_live_route_addr("mh-bb-keep", keep_addr));
            fail_list_routes.store(true, AtomicOrd::SeqCst);
            let r2 = client
                .reconcile_managed_routes(&["mh-bb-"], vec![keep_req.clone()])
                .await
                .unwrap();
            assert_eq!(r2.failed, 1);
            assert_eq!(r2.updated, 0);
            assert_eq!(r2.registered, 0);
            assert_eq!(
                register_calls.load(AtomicOrd::SeqCst),
                2,
                "inconclusive GET /v1/routes must defer re-registration of unchanged confirmed route"
            );

            // Once `GET /v1/routes` recovers, next reconcile adopts the original listener!
            fail_list_routes.store(false, AtomicOrd::SeqCst);
            let r3 = client
                .reconcile_managed_routes(&["mh-bb-"], vec![keep_req])
                .await
                .unwrap();
            assert_eq!(r3.kept, 1);
            assert_eq!(r3.updated, 0);
            assert_eq!(register_calls.load(AtomicOrd::SeqCst), 2);
            assert_eq!(
                client
                    .lookup_active_route("mh-bb-keep")
                    .map(|r| r.local_listen_addr),
                Some(keep_addr)
            );

            client.shutdown().await;
            srv.abort();
        }

        #[tokio::test]
        async fn trunk_control_rpcs_and_uds_hft1_attach_roundtrip() {
            use tokio::io::AsyncBufReadExt;

            let dir = std::env::temp_dir().join(format!(
                "mh-fabric-trunk-test-{}",
                std::process::id() ^ 0x5a5a_1234
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let ctrl_sock = dir.join("fabricd.sock");
            let data_sock = dir.join("trunk-data.sock");
            let data_uri = format!("unix://{}", data_sock.display());

            let ctrl_listener = UnixListener::bind(&ctrl_sock).unwrap();
            let data_uri_srv = data_uri.clone();
            let ctrl_task = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = ctrl_listener.accept().await else {
                        break;
                    };
                    let mut buf = vec![0u8; 64 * 1024];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let first_line = raw.lines().next().unwrap_or("");
                    let parts: Vec<&str> = first_line.split_whitespace().collect();
                    let (method, path) = (
                        parts.first().copied().unwrap_or(""),
                        parts.get(1).copied().unwrap_or(""),
                    );
                    let body = raw
                        .split_once("\r\n\r\n")
                        .map(|(_, b)| b.as_bytes())
                        .unwrap_or(&[]);

                    let (status, payload) = match (method, path) {
                        ("GET", "/v1/health") => (
                            200u16,
                            serde_json::json!({
                                "status": "ok",
                                "protocol": "v1",
                                "node_id": "hyonix-hk",
                                "version": "1.2.0",
                                "dataplane_name": "splice",
                                "kernel_fastpath": true,
                                "active_businesses": 0,
                                "active_routes": 0
                            }),
                        ),
                        ("POST", "/v1/businesses/register") => (
                            200,
                            serde_json::json!({
                                "lease_id": "lease-trunk-1",
                                "ttl_secs": 60
                            }),
                        ),
                        ("GET", "/v1/trunk/capabilities") => (
                            200,
                            serde_json::to_value(TrunkCapabilityResponse {
                                trunk_enabled: true,
                                allow_transit: true,
                                allow_passthrough: false,
                                enable_ktls: true,
                                enable_metered_ktls: false,
                                trunk_port: DEFAULT_TRUNK_PORT,
                                data_attach_endpoint: data_uri_srv.clone(),
                                max_lanes: MAX_TRUNK_LANES,
                                max_hops: MAX_TRUNK_HOPS,
                                snapshot_generation: 9,
                                snapshot_complete: true,
                                local: TrunkCapability {
                                    node_id: "hyonix-hk".into(),
                                    kernel_release: "6.12.0".into(),
                                    cpu_model: "AMD EPYC".into(),
                                    aes: true,
                                    vaes: true,
                                    avx512f: false,
                                    sha_ni: true,
                                    tx_checksum: true,
                                    ktls_aes_tx_rx: true,
                                    ktls_chacha_tx_rx: true,
                                    ktls_rekey: false,
                                    metered_ktls_qualified: true,
                                    capability_generation: 3,
                                },
                                supported_modes: vec![TrunkProtectionMode::E2eTls13],
                                supported_ciphers: vec![
                                    TrunkCipherDto::Aes128Gcm,
                                    TrunkCipherDto::ChaCha20Poly1305,
                                ],
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/trunk/services/register") => {
                            let req: RegisterTrunkServiceRequest =
                                serde_json::from_slice(body).unwrap();
                            assert_eq!(req.local_target, TrunkLocalTarget::AcceptPull);
                            (
                                200,
                                serde_json::to_value(RegisterTrunkServiceResponse {
                                    service_id: "svc-mh-v3".into(),
                                    service_tag: req.service_tag,
                                    service_mapping_generation: 1,
                                    one_shot: req.one_shot,
                                    ttl_secs: req.ttl_secs,
                                    expires_at_ms: 1_750_000_060_000,
                                })
                                .unwrap(),
                            )
                        }
                        ("POST", "/v1/trunk/services/heartbeat") => {
                            let req: TrunkServiceHeartbeatRequest =
                                serde_json::from_slice(body).unwrap();
                            (
                                200,
                                serde_json::to_value(TrunkServiceHeartbeatResponse {
                                    service_id: req.service_id,
                                    service_tag: req.service_tag,
                                    service_mapping_generation: req.service_mapping_generation,
                                    ttl_secs: 60,
                                    expires_at_ms: 1_750_000_120_000,
                                    active_flows: 1,
                                })
                                .unwrap(),
                            )
                        }
                        ("POST", "/v1/trunk/plan") => {
                            let req: PlanTrunkRequest = serde_json::from_slice(body).unwrap();
                            (
                                200,
                                serde_json::to_value(PlanTrunkResponse {
                                    eligible: true,
                                    dst_node_id: req.dst_node_id,
                                    service_tag: req.service_tag,
                                    mode: req.mode,
                                    selected: Some(TrunkPlannedPath {
                                        manifest_id: "m:mh:hk-la".into(),
                                        manifest_hash_hex: "c".repeat(64),
                                        effective_chain: vec![
                                            "hyonix-hk".into(),
                                            "hyonix-la".into(),
                                        ],
                                        hop_count: 1,
                                        recommended_cipher: TrunkCipherDto::Aes128Gcm,
                                        recommended_lanes: 8,
                                        max_lanes: 8,
                                        est_rtt_ms: 143.5,
                                        backup_only: false,
                                        route_generation: 42,
                                        graph_epoch: 11,
                                        expires_at_ms: 1_750_003_600_000,
                                    }),
                                    alternates: vec![],
                                    error_code: None,
                                    reason: "ok".into(),
                                })
                                .unwrap(),
                            )
                        }
                        ("POST", "/v1/trunk/dial") => {
                            let req: DialTrunkRequest = serde_json::from_slice(body).unwrap();
                            if req.dst_node_id == "denied-node" {
                                (
                                    403,
                                    serde_json::json!({
                                        "code": "carrier_policy_rejected",
                                        "error": "denied by carrier policy"
                                    }),
                                )
                            } else {
                                assert_eq!(
                                    req.bounded_transfer_bytes,
                                    Some(16 * 1024 * 1024 * 1024)
                                );
                                (
                                    200,
                                    serde_json::to_value(DialTrunkResponse {
                                        flow_id: "0123456789abcdef0123456789abcdef".into(),
                                        attach_endpoint: data_uri_srv.clone(),
                                        attach_ticket: "a".repeat(64),
                                        route_generation: 42,
                                        effective_chain: vec![
                                            "hyonix-hk".into(),
                                            req.dst_node_id,
                                        ],
                                        mode: req.mode,
                                        cipher: TrunkCipherDto::Aes128Gcm,
                                        channel_binding_hex: "d".repeat(64),
                                        attach_timeout_ms: 3000,
                                    })
                                    .unwrap(),
                                )
                            }
                        }
                        ("POST", "/v1/trunk/accept") => {
                            let req: AcceptTrunkRequest = serde_json::from_slice(body).unwrap();
                            (
                                200,
                                serde_json::to_value(AcceptTrunkResponse {
                                    flow_id: "0123456789abcdef0123456789abcdef".into(),
                                    bundle_id: "fedcba9876543210fedcba9876543210".into(),
                                    lane_index: 0,
                                    lane_count: 4,
                                    origin_node_id: "hyonix-hk".into(),
                                    service_tag: req.service_tag,
                                    mode: TrunkProtectionMode::E2eTls13,
                                    cipher: TrunkCipherDto::Aes128Gcm,
                                    channel_binding_hex: "d".repeat(64),
                                    attach_endpoint: data_uri_srv.clone(),
                                    attach_ticket: "a".repeat(64),
                                    attach_timeout_ms: 3000,
                                    route_generation: 42,
                                })
                                .unwrap(),
                            )
                        }
                        ("DELETE", "/v1/trunk/flows/0123456789abcdef0123456789abcdef") => (
                            200,
                            serde_json::to_value(DeleteResourceResponse {
                                resource_id: "0123456789abcdef0123456789abcdef".into(),
                                removed: true,
                            })
                            .unwrap(),
                        ),
                        _ => (
                            404,
                            serde_json::json!({
                                "code": "not_found",
                                "error": format!("unhandled {method} {path}")
                            }),
                        ),
                    };
                    let body_bytes = serde_json::to_vec(&payload).unwrap();
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body_bytes.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&body_bytes).await;
                }
            });

            // Mock trunk-data.sock server testing exact HFT1-ATTACH <ticket>\n -> OK\n handshake
            let data_listener = UnixListener::bind(&data_sock).unwrap();
            let expected_ticket = "a".repeat(64);
            let data_task = tokio::spawn(async move {
                for _ in 0..2 {
                    let (stream, _) = data_listener.accept().await.unwrap();
                    let mut reader = tokio::io::BufReader::new(stream);
                    let mut line = String::new();
                    reader.read_line(&mut line).await.unwrap();
                    let mut inner = reader.into_inner();
                    if line == format!("HFT1-ATTACH {expected_ticket}\n") {
                        inner.write_all(b"OK\n").await.unwrap();
                        let mut ping = [0u8; 4];
                        inner.read_exact(&mut ping).await.unwrap();
                        assert_eq!(&ping, b"PING");
                        inner.write_all(b"PONG").await.unwrap();
                    } else {
                        inner.write_all(b"ERR unknown_ticket\n").await.unwrap();
                    }
                }
            });

            let client = FabricClientHandle::detect_and_connect_with_config(
                FabricClientConfig::for_socket(&ctrl_sock),
            )
            .await
            .expect("mock fabricd connected");

            let caps = client.trunk_capabilities().await.unwrap();
            assert!(caps.trunk_enabled);
            assert!(caps.local.ktls_aes_tx_rx);

            let svc = client
                .register_trunk_service(RegisterTrunkServiceRequest {
                    business_id: String::new(),
                    tenant_id: "org-1".into(),
                    service_tag: "mh.cp.v3".into(),
                    local_target: TrunkLocalTarget::AcceptPull,
                    permitted_modes: vec![TrunkProtectionMode::E2eTls13],
                    max_lanes: 8,
                    one_shot: false,
                    ttl_secs: 30,
                    authorization_ref: Some("grant-tok".into()),
                })
                .await
                .unwrap();
            assert_eq!(svc.service_id, "svc-mh-v3");

            let hb = client
                .heartbeat_trunk_service(TrunkServiceHeartbeatRequest {
                    business_id: String::new(),
                    service_id: svc.service_id.clone(),
                    service_tag: "mh.cp.v3".into(),
                    service_mapping_generation: svc.service_mapping_generation,
                })
                .await
                .unwrap();
            assert_eq!(hb.active_flows, 1);

            let plan = client
                .plan_trunk(PlanTrunkRequest {
                    business_id: String::new(),
                    tenant_id: Some("org-1".into()),
                    dst_node_id: "hyonix-la".into(),
                    service_tag: "mh.cp.v3".into(),
                    mode: TrunkProtectionMode::E2eTls13,
                    preferred_cipher: TrunkCipherDto::Auto,
                    traffic_class: TrafficClass::Bulk,
                    requested_lanes: 8,
                    allow_backup_only: false,
                })
                .await
                .unwrap();
            assert!(plan.eligible);
            assert_eq!(plan.selected.as_ref().unwrap().recommended_lanes, 8);

            let dial = client
                .dial_trunk(DialTrunkRequest {
                    business_id: String::new(),
                    tenant_id: Some("org-1".into()),
                    dst_node_id: "hyonix-la".into(),
                    service_tag: "mh.cp.v3".into(),
                    mode: TrunkProtectionMode::E2eTls13,
                    cipher: TrunkCipherDto::Auto,
                    traffic_class: TrafficClass::Bulk,
                    bundle_id: "fedcba9876543210fedcba9876543210".into(),
                    lane_index: 0,
                    lane_count: 4,
                    authorization_ref: "grant-tok".into(),
                    manifest_hash_hex: Some("c".repeat(64)),
                    allow_backup_only: false,
                    bounded_transfer_bytes: Some(16 * 1024 * 1024 * 1024),
                })
                .await
                .unwrap();
            let validated_path = client
                .validate_trunk_attach_endpoint(&dial.attach_endpoint)
                .unwrap();
            assert_eq!(validated_path, data_sock);

            // Hard-deny policy error classification on dial
            let denied = client
                .dial_trunk(DialTrunkRequest {
                    business_id: String::new(),
                    tenant_id: None,
                    dst_node_id: "denied-node".into(),
                    service_tag: "mh.cp.v3".into(),
                    mode: TrunkProtectionMode::E2eTls13,
                    cipher: TrunkCipherDto::Auto,
                    traffic_class: TrafficClass::Bulk,
                    bundle_id: "fedcba9876543210fedcba9876543210".into(),
                    lane_index: 0,
                    lane_count: 1,
                    authorization_ref: "grant-tok".into(),
                    manifest_hash_hex: None,
                    allow_backup_only: false,
                    bounded_transfer_bytes: None,
                })
                .await
                .unwrap_err();
            assert_eq!(
                denied.trunk_error_code(),
                Some(TrunkErrorCode::CarrierPolicyRejected)
            );
            assert!(denied.is_trunk_hard_deny());
            assert!(!denied.allows_trunk_authorized_fallback());

            // Valid HFT1-ATTACH handshake + bidirectional stream I/O
            let mut attached = FabricClientHandle::attach_uds_trunk_stream(
                &validated_path,
                &dial.attach_ticket,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
            attached.write_all(b"PING").await.unwrap();
            let mut pong = [0u8; 4];
            attached.read_exact(&mut pong).await.unwrap();
            assert_eq!(&pong, b"PONG");

            // Rejected ticket must return error
            let bad_attach = FabricClientHandle::attach_uds_trunk_stream(
                &validated_path,
                &"b".repeat(64),
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
            assert!(bad_attach.to_string().contains("HFT1-ATTACH"));

            let acc = client
                .accept_trunk(AcceptTrunkRequest {
                    business_id: String::new(),
                    tenant_id: Some("org-1".into()),
                    service_id: svc.service_id,
                    service_tag: "mh.cp.v3".into(),
                    flow_id: None,
                    wait_timeout_ms: 1000,
                    authorization_ref: Some("grant-tok".into()),
                })
                .await
                .unwrap();
            assert_eq!(acc.flow_id, dial.flow_id);

            let del = client.delete_trunk_flow(&dial.flow_id).await.unwrap();
            assert!(del.removed);

            client.shutdown().await;
            ctrl_task.abort();
            let _ = data_task.await;
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[tokio::test]
        async fn trunk_rpcs_auto_reregister_expired_business_but_hard_deny_real_auth_revocation() {
            use std::sync::atomic::{AtomicUsize, Ordering};
            use tokio::net::UnixListener;

            let business_id = "meshharbor-bulk-v3";
            let expired_unreg = FabricClientError::Api {
                status: 401,
                code: "authorization_revoked".into(),
                message: "business `meshharbor-bulk-v3` is not registered".into(),
            };
            assert!(expired_unreg.needs_trunk_re_register(business_id));
            assert!(!expired_unreg.needs_re_register());

            let expired_lease = FabricClientError::Api {
                status: 401,
                code: "authorization_revoked".into(),
                message: "business `meshharbor-bulk-v3` lease has expired".into(),
            };
            assert!(expired_lease.needs_trunk_re_register(business_id));
            assert!(!expired_lease.needs_trunk_re_register("another-service"));
            let missing = FabricClientError::Api {
                status: 404,
                code: "business_not_found".into(),
                message: format!("business `{business_id}` is not registered"),
            };
            assert!(missing.needs_trunk_re_register(business_id));
            assert!(!missing.needs_trunk_re_register("another-service"));

            for real_deny_msg in [
                "device is not registered",
                "authorization lease has expired",
                "business `another-service` is not registered",
                "business `meshharbor-bulk-v3` lease has expired, policy denied",
                "invalid auth token",
                "missing_business_token",
                "device is in receive-only containment",
                "carrier policy denied",
            ] {
                let err = FabricClientError::Api {
                    status: 401,
                    code: "authorization_revoked".into(),
                    message: real_deny_msg.into(),
                };
                assert!(
                    !err.needs_trunk_re_register(business_id),
                    "real auth denial `{real_deny_msg}` must NEVER be treated as unregistered business"
                );
                assert!(!err.needs_re_register());
                assert!(err.is_trunk_hard_deny());
                assert!(!err.allows_trunk_authorized_fallback());
            }

            // 2. Live UDS mock server simulating 60s business lease expiry on EVERY trunk RPC
            //    (`plan_trunk`, `dial_trunk`, `register_trunk_service`, `accept_trunk`) followed
            //    by automatic re-registration and success, PLUS verifying real `invalid auth token`
            //    401 does NOT retry and returns hard-deny!
            let dir = std::env::temp_dir().join(format!(
                "mh-fabric-rereg-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let ctrl_sock = dir.join("fabricd.sock");
            let data_sock = dir.join("trunk-data.sock");
            let data_ep = format!("unix://{}", data_sock.display());

            let reg_count = Arc::new(AtomicUsize::new(0));
            let plan_hits = Arc::new(AtomicUsize::new(0));
            let dial_hits = Arc::new(AtomicUsize::new(0));
            let svc_hits = Arc::new(AtomicUsize::new(0));
            let svc_hb_hits = Arc::new(AtomicUsize::new(0));
            let acc_hits = Arc::new(AtomicUsize::new(0));
            let bad_tok_hits = Arc::new(AtomicUsize::new(0));

            let reg_c = Arc::clone(&reg_count);
            let plan_c = Arc::clone(&plan_hits);
            let dial_c = Arc::clone(&dial_hits);
            let svc_c = Arc::clone(&svc_hits);
            let svc_hb_c = Arc::clone(&svc_hb_hits);
            let acc_c = Arc::clone(&acc_hits);
            let bad_c = Arc::clone(&bad_tok_hits);
            let data_ep_c = data_ep.clone();

            let ctrl_listener = UnixListener::bind(&ctrl_sock).unwrap();
            let ctrl_task = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = ctrl_listener.accept().await else {
                        break;
                    };
                    let mut buf = vec![0u8; 16384];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let expired_401 = (
                        "401 Unauthorized",
                        r#"{"code":"authorization_revoked","error":"business `meshharbor-bulk-v3` is not registered"}"#.to_owned(),
                    );
                    let (status, body) = if req.starts_with("GET /v1/health") {
                        (
                            "200 OK",
                            r#"{"status":"ok","node_id":"hyonix-hk","version":"1.0.0","protocol":"v1","kernel_fastpath":true,"active_businesses":1,"active_routes":0}"#.to_owned(),
                        )
                    } else if req.starts_with("POST /v1/businesses/register") {
                        let k = reg_c.fetch_add(1, Ordering::SeqCst) + 1;
                        (
                            "200 OK",
                            format!(r#"{{"lease_id":"lease-{k}","ttl_secs":60}}"#),
                        )
                    } else if req.starts_with("POST /v1/trunk/plan") {
                        if req.contains("\"dst_node_id\":\"real-auth-fail\"") {
                            bad_c.fetch_add(1, Ordering::SeqCst);
                            (
                                "401 Unauthorized",
                                r#"{"code":"authorization_revoked","error":"invalid auth token"}"#
                                    .to_owned(),
                            )
                        } else if plan_c.fetch_add(1, Ordering::SeqCst) == 0 {
                            expired_401
                        } else {
                            (
                                "200 OK",
                                serde_json::to_string(&PlanTrunkResponse {
                                    eligible: true,
                                    dst_node_id: "hyonix-sg".into(),
                                    service_tag: "mh.cp.v3".into(),
                                    mode: TrunkProtectionMode::E2eTls13,
                                    selected: Some(TrunkPlannedPath {
                                        manifest_id: "m:mh:hk-sg".into(),
                                        manifest_hash_hex: "c".repeat(64),
                                        effective_chain: vec![
                                            "hyonix-hk".into(),
                                            "hyonix-sg".into(),
                                        ],
                                        hop_count: 1,
                                        recommended_cipher: TrunkCipherDto::Aes128Gcm,
                                        recommended_lanes: 4,
                                        max_lanes: 8,
                                        est_rtt_ms: 35.0,
                                        backup_only: false,
                                        route_generation: 1,
                                        graph_epoch: 1,
                                        expires_at_ms: 4_102_444_800_000,
                                    }),
                                    alternates: vec![],
                                    error_code: None,
                                    reason: "ok".into(),
                                })
                                .unwrap(),
                            )
                        }
                    } else if req.starts_with("POST /v1/trunk/dial") {
                        if dial_c.fetch_add(1, Ordering::SeqCst) == 0 {
                            expired_401
                        } else {
                            (
                                "200 OK",
                                serde_json::to_string(&DialTrunkResponse {
                                    flow_id: "flow-rereg-1".into(),
                                    attach_endpoint: data_ep_c.clone(),
                                    attach_ticket: "a".repeat(64),
                                    route_generation: 1,
                                    effective_chain: vec!["hyonix-hk".into(), "hyonix-sg".into()],
                                    mode: TrunkProtectionMode::E2eTls13,
                                    cipher: TrunkCipherDto::Aes128Gcm,
                                    channel_binding_hex: "c".repeat(64),
                                    attach_timeout_ms: 5000,
                                })
                                .unwrap(),
                            )
                        }
                    } else if req.starts_with("POST /v1/trunk/services/register") {
                        if svc_c.fetch_add(1, Ordering::SeqCst) == 0 {
                            expired_401
                        } else {
                            (
                                "200 OK",
                                serde_json::to_string(&RegisterTrunkServiceResponse {
                                    service_id: "svc-rereg-1".into(),
                                    service_tag: "mh.cp.v3".into(),
                                    service_mapping_generation: 2,
                                    one_shot: false,
                                    ttl_secs: 30,
                                    expires_at_ms: 4_102_444_800_000,
                                })
                                .unwrap(),
                            )
                        }
                    } else if req.starts_with("POST /v1/trunk/services/heartbeat") {
                        if svc_hb_c.fetch_add(1, Ordering::SeqCst) == 0 {
                            (
                                "401 Unauthorized",
                                r#"{"code":"authorization_revoked","error":"business `meshharbor-bulk-v3` lease has expired"}"#.to_owned(),
                            )
                        } else {
                            (
                                "200 OK",
                                serde_json::to_string(&TrunkServiceHeartbeatResponse {
                                    service_id: "svc-rereg-1".into(),
                                    service_tag: "mh.cp.v3".into(),
                                    service_mapping_generation: 2,
                                    ttl_secs: 30,
                                    expires_at_ms: 4_102_444_800_000,
                                    active_flows: 0,
                                })
                                .unwrap(),
                            )
                        }
                    } else if req.starts_with("POST /v1/trunk/accept") {
                        if acc_c.fetch_add(1, Ordering::SeqCst) == 0 {
                            expired_401
                        } else {
                            (
                                "200 OK",
                                serde_json::to_string(&AcceptTrunkResponse {
                                    flow_id: "flow-rereg-1".into(),
                                    bundle_id: "11".repeat(16),
                                    lane_index: 0,
                                    lane_count: 1,
                                    origin_node_id: "hyonix-hk".into(),
                                    service_tag: "mh.cp.v3".into(),
                                    mode: TrunkProtectionMode::E2eTls13,
                                    cipher: TrunkCipherDto::Aes128Gcm,
                                    channel_binding_hex: "c".repeat(64),
                                    attach_endpoint: data_ep_c.clone(),
                                    attach_ticket: "a".repeat(64),
                                    attach_timeout_ms: 5000,
                                    route_generation: 1,
                                })
                                .unwrap(),
                            )
                        }
                    } else {
                        ("200 OK", r#"{"ok":true}"#.to_owned())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                }
            });

            let mut cfg = FabricClientConfig::for_socket(&ctrl_sock);
            cfg.business_id = "meshharbor-bulk-v3".into();
            let client = FabricClientHandle::detect_and_connect_with_config(cfg)
                .await
                .expect("connect to mock fabricd");
            client
                .ensure_registered()
                .await
                .expect("initial business registration");
            assert_eq!(reg_count.load(Ordering::SeqCst), 1);

            // Each trunk RPC hits 401 unregistered-business once, auto-re-registers, and succeeds!
            let plan = client
                .plan_trunk(PlanTrunkRequest {
                    business_id: String::new(),
                    tenant_id: Some("org-1".into()),
                    dst_node_id: "hyonix-sg".into(),
                    service_tag: "mh.cp.v3".into(),
                    mode: TrunkProtectionMode::E2eTls13,
                    preferred_cipher: TrunkCipherDto::Auto,
                    traffic_class: TrafficClass::Bulk,
                    requested_lanes: 4,
                    allow_backup_only: false,
                })
                .await
                .expect("plan_trunk must recover after business lease expiry");
            assert!(plan.eligible);
            assert_eq!(plan_hits.load(Ordering::SeqCst), 2);

            let dial = client
                .dial_trunk(DialTrunkRequest {
                    business_id: String::new(),
                    tenant_id: Some("org-1".into()),
                    dst_node_id: "hyonix-sg".into(),
                    service_tag: "mh.cp.v3".into(),
                    mode: TrunkProtectionMode::E2eTls13,
                    cipher: TrunkCipherDto::Auto,
                    traffic_class: TrafficClass::Bulk,
                    bundle_id: "11".repeat(16),
                    lane_index: 0,
                    lane_count: 1,
                    authorization_ref: "tok".into(),
                    manifest_hash_hex: None,
                    bounded_transfer_bytes: Some(1024),
                    allow_backup_only: false,
                })
                .await
                .expect("dial_trunk must recover after business lease expiry");
            assert_eq!(dial.flow_id, "flow-rereg-1");
            assert_eq!(dial_hits.load(Ordering::SeqCst), 2);

            let svc = client
                .register_trunk_service(RegisterTrunkServiceRequest {
                    business_id: String::new(),
                    tenant_id: "org-1".into(),
                    service_tag: "mh.cp.v3".into(),
                    local_target: TrunkLocalTarget::AcceptPull,
                    permitted_modes: vec![TrunkProtectionMode::E2eTls13],
                    max_lanes: 8,
                    one_shot: false,
                    ttl_secs: 30,
                    authorization_ref: Some("tok".into()),
                })
                .await
                .expect("register_trunk_service must recover after business lease expiry");
            assert_eq!(svc.service_id, "svc-rereg-1");
            assert_eq!(svc_hits.load(Ordering::SeqCst), 2);

            let svc_hb = client
                .heartbeat_trunk_service(TrunkServiceHeartbeatRequest {
                    business_id: String::new(),
                    service_id: svc.service_id.clone(),
                    service_tag: "mh.cp.v3".into(),
                    service_mapping_generation: 2,
                })
                .await
                .expect("heartbeat_trunk_service must recover after business lease expiry");
            assert_eq!(svc_hb.service_id, "svc-rereg-1");
            assert_eq!(svc_hb_hits.load(Ordering::SeqCst), 2);

            let acc = client
                .accept_trunk(AcceptTrunkRequest {
                    business_id: String::new(),
                    tenant_id: Some("org-1".into()),
                    service_id: svc.service_id,
                    service_tag: "mh.cp.v3".into(),
                    flow_id: None,
                    wait_timeout_ms: 1000,
                    authorization_ref: Some("tok".into()),
                })
                .await
                .expect("accept_trunk must recover after business lease expiry");
            assert_eq!(acc.flow_id, "flow-rereg-1");
            assert_eq!(acc_hits.load(Ordering::SeqCst), 2);
            // 1 initial + 5 automatic re-registrations!
            assert_eq!(reg_count.load(Ordering::SeqCst), 6);

            // Real `401 authorization_revoked: invalid auth token` MUST NOT retry or re-register!
            let denied = client
                .plan_trunk(PlanTrunkRequest {
                    business_id: String::new(),
                    tenant_id: Some("org-1".into()),
                    dst_node_id: "real-auth-fail".into(),
                    service_tag: "mh.cp.v3".into(),
                    mode: TrunkProtectionMode::E2eTls13,
                    preferred_cipher: TrunkCipherDto::Auto,
                    traffic_class: TrafficClass::Bulk,
                    requested_lanes: 4,
                    allow_backup_only: false,
                })
                .await
                .expect_err("real invalid auth token MUST fail closed");
            assert!(denied.is_trunk_hard_deny());
            assert!(!denied.allows_trunk_authorized_fallback());
            assert!(!denied.needs_re_register());
            assert_eq!(
                bad_tok_hits.load(Ordering::SeqCst),
                1,
                "must NOT retry real auth denial"
            );
            assert_eq!(
                reg_count.load(Ordering::SeqCst),
                6,
                "must NOT re-register on real auth denial"
            );

            client.shutdown().await;
            ctrl_task.abort();
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[tokio::test]
        async fn bind_delete_ingress_endpoint_and_list_exits_enforce_app_safe_wire_contract() {
            let tmp = tempfile::tempdir().expect("tempdir");
            let ctrl_sock = tmp.path().join("fabricd.sock");
            let ctrl_listener = UnixListener::bind(&ctrl_sock).expect("bind mock fabricd");

            let captured_bind_body = Arc::new(std::sync::Mutex::new(Option::<String>::None));
            let captured_delete_path = Arc::new(std::sync::Mutex::new(Option::<String>::None));
            let body_c = Arc::clone(&captured_bind_body);
            let del_c = Arc::clone(&captured_delete_path);

            let server = tokio::spawn(async move {
                while let Ok((mut stream, _)) = ctrl_listener.accept().await {
                    let mut buf = vec![0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let first_line = req.lines().next().unwrap_or("");
                    let body_part = req
                        .split_once("\r\n\r\n")
                        .map(|(_, b)| b.to_string())
                        .unwrap_or_default();

                    let (status, resp_body) = if first_line.starts_with("GET /v1/health ") {
                        (
                            "200 OK",
                            serde_json::to_string(&HealthResponse {
                                status: "ok".into(),
                                node_id: "po0-gz".into(),
                                version: "0.2.0".into(),
                                protocol: PROTOCOL_VERSION.into(),
                                kernel_fastpath: true,
                                dataplane_name: "splice".into(),
                                capabilities: DataplaneCapabilityStatus::default(),
                                active_businesses: 0,
                                active_routes: 0,
                            })
                            .unwrap(),
                        )
                    } else if first_line.starts_with("POST /v1/businesses/register ") {
                        (
                            "200 OK",
                            serde_json::to_string(&RegisterBusinessResponse {
                                lease_id: "lease-ep-1".into(),
                                ttl_secs: 60,
                            })
                            .unwrap(),
                        )
                    } else if first_line.starts_with("POST /v1/fabric/endpoints ") {
                        *body_c.lock().unwrap() = Some(body_part.clone());
                        let parsed: BindIngressEndpointRequest =
                            serde_json::from_str(&body_part).unwrap();
                        (
                            "200 OK",
                            serde_json::to_string(&IngressEndpointStatus {
                                endpoint_id: parsed.endpoint_id,
                                tenant_id: "t-default".into(),
                                business_id: "meshharbord".into(),
                                listen_addr: parsed.listen_addr,
                                protocol: parsed.protocol,
                                egress_node_id: parsed.egress_node_id,
                                service_tag: parsed.service_tag,
                                traffic_class: parsed.traffic_class,
                                active_manifest_id: Some("mf-gz-fra-01".into()),
                                active_hop_count: 3,
                                healthy: true,
                                active_flows: 0,
                                swaps_total: 0,
                            })
                            .unwrap(),
                        )
                    } else if first_line.starts_with("DELETE /v1/fabric/endpoints/") {
                        let path = first_line.split_whitespace().nth(1).unwrap_or("").to_string();
                        *del_c.lock().unwrap() = Some(path.clone());
                        let id = path.rsplit('/').next().unwrap_or("").to_string();
                        (
                            "200 OK",
                            serde_json::to_string(&DeleteResourceResponse {
                                resource_id: id,
                                removed: true,
                            })
                            .unwrap(),
                        )
                    } else if first_line.starts_with("GET /v1/fabric/exits ") {
                        (
                            "200 OK",
                            serde_json::to_string(&ListReachableExitsResponse {
                                exits: vec![
                                    ReachableExitSummary {
                                        node_id: "ruvds-fra".into(),
                                        service_tags: vec!["mh.vpn.vless".into()],
                                        healthy: true,
                                        estimated_rtt_ms: Some(148.5),
                                    },
                                    ReachableExitSummary {
                                        node_id: "hyonix-hk".into(),
                                        service_tags: vec!["mh.vpn.ss2022".into()],
                                        healthy: true,
                                        estimated_rtt_ms: Some(12.2),
                                    },
                                ],
                            })
                            .unwrap(),
                        )
                    } else {
                        ("404 Not Found", r#"{"code":"not_found","error":"unknown"}"#.into())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                }
            });

            let client =
                FabricClientHandle::detect_and_connect_with_config(FabricClientConfig::for_socket(
                    &ctrl_sock,
                ))
                .await
                .expect("connect to mock fabricd");

            // Invalid endpoint_id or service_tag must be rejected client-side before any RPC!
            assert!(
                client
                    .bind_ingress_endpoint(
                        "../escape",
                        "0.0.0.0:14443".parse().unwrap(),
                        L4Protocol::Tcp,
                        "ruvds-fra",
                        "mh.vpn.vless",
                        TrafficClass::Interactive,
                    )
                    .await
                    .is_err()
            );
            assert!(
                client
                    .bind_ingress_endpoint(
                        "cell-gz-fra",
                        "0.0.0.0:14443".parse().unwrap(),
                        L4Protocol::Tcp,
                        "ruvds-fra",
                        "BAD TAG!",
                        TrafficClass::Interactive,
                    )
                    .await
                    .is_err()
            );

            // Valid logical endpoint bind succeeds and MUST NOT emit any physical override fields!
            let ep = client
                .bind_ingress_endpoint(
                    "cell-gz-fra",
                    "0.0.0.0:14443".parse().unwrap(),
                    L4Protocol::Tcp,
                    "ruvds-fra",
                    "mh.vpn.vless",
                    TrafficClass::Interactive,
                )
                .await
                .expect("bind_ingress_endpoint must succeed");
            assert_eq!(ep.endpoint_id, "cell-gz-fra");
            assert_eq!(ep.egress_node_id, "ruvds-fra");
            assert!(ep.healthy);

            let raw_json = captured_bind_body.lock().unwrap().clone().unwrap();
            assert!(!raw_json.contains("pin_hops"));
            assert!(!raw_json.contains("eligible_links"));
            assert!(!raw_json.contains("operator_override"));
            assert!(!raw_json.contains("routing_mode"));

            let exits = client
                .list_reachable_exits()
                .await
                .expect("list_reachable_exits must succeed");
            assert_eq!(exits.len(), 2);
            assert_eq!(exits[0].node_id, "ruvds-fra");
            assert_eq!(exits[1].node_id, "hyonix-hk");

            let deleted = client
                .delete_ingress_endpoint("cell-gz-fra")
                .await
                .expect("delete_ingress_endpoint must succeed");
            assert!(deleted.removed);
            assert_eq!(
                captured_delete_path.lock().unwrap().as_deref(),
                Some("/v1/fabric/endpoints/cell-gz-fra")
            );

            client.shutdown().await;
            server.abort();
        }

        #[tokio::test]
        async fn remove_live_route_noop_during_scrub_does_not_wake_route_event_watchers() {
            let tmp = tempfile::tempdir().unwrap();
            let ctrl_sock = tmp.path().join("fabricd-noop-remove.sock");
            let listener = UnixListener::bind(&ctrl_sock).unwrap();

            // Populate 46 persistent/foreign routes mimicking po0-hk's fabricd table.
            let foreign_routes: Vec<ListedFabricRoute> = (0..46)
                .map(|i| ListedFabricRoute {
                    route_id: format!("persistent-vpn-{i}"),
                    business_id: "xboard-vpn".into(),
                    protocol: L4Protocol::Tcp,
                    target_node_id: "hyonix-hk".into(),
                    target_addr: format!("103.131.130.148:{}", 21000 + i),
                    local_listen_addr: Some(SocketAddr::from(([127, 0, 0, 1], 31000 + i as u16))),
                    kernel_fastpath: true,
                    persistent: true,
                    effective_chain: Vec::new(),
                    dataplane_mode: None,
                })
                .collect();
            let live_managed: Arc<tokio::sync::Mutex<HashMap<String, RegisterRouteRequest>>> =
                Arc::new(tokio::sync::Mutex::new(HashMap::new()));
            let srv_managed = Arc::clone(&live_managed);
            let srv_foreign = foreign_routes.clone();

            let server = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = Vec::with_capacity(2048);
                    let mut chunk = [0u8; 2048];
                    let end = loop {
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p;
                        }
                        let Ok(n) = stream.read(&mut chunk).await else { return };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    };
                    let head = std::str::from_utf8(&buf[..end]).unwrap();
                    let first_line = head.lines().next().unwrap_or("");
                    let content_len: usize = head
                        .lines()
                        .skip(1)
                        .filter_map(|l| l.split_once(':'))
                        .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.trim().parse().ok())
                        .unwrap_or(0);
                    let mut body = buf[end + 4..].to_vec();
                    if body.len() < content_len {
                        let start = body.len();
                        body.resize(content_len, 0);
                        if stream.read_exact(&mut body[start..]).await.is_err() {
                            return;
                        }
                    } else {
                        body.truncate(content_len);
                    }

                    let (status, resp_body) = if first_line.starts_with("GET /v1/health ") {
                        (
                            "200 OK",
                            serde_json::to_string(&HealthResponse {
                                status: "ok".into(),
                                node_id: "po0-hk".into(),
                                version: "0.4.0".into(),
                                protocol: PROTOCOL_VERSION.into(),
                                kernel_fastpath: true,
                                dataplane_name: "linux-udp-batch".into(),
                                capabilities: Default::default(),
                                active_businesses: 1,
                                active_routes: srv_foreign.len(),
                            })
                            .unwrap(),
                        )
                    } else if first_line.starts_with("POST /v1/businesses/register ") {
                        (
                            "200 OK",
                            serde_json::to_string(&RegisterBusinessResponse {
                                lease_id: "lease-noop-1".into(),
                                ttl_secs: 60,
                            })
                            .unwrap(),
                        )
                    } else if first_line.starts_with("GET /v1/routes ") {
                        let mut routes = srv_foreign.clone();
                        for (id, req) in srv_managed.lock().await.iter() {
                            routes.push(ListedFabricRoute {
                                route_id: id.clone(),
                                business_id: req.business_id.clone(),
                                protocol: req.protocol,
                                target_node_id: req.target_node_id.clone(),
                                target_addr: req.target_addr.clone(),
                                local_listen_addr: Some(SocketAddr::from(([127, 0, 0, 1], 44123))),
                                kernel_fastpath: true,
                                persistent: false,
                                effective_chain: Vec::new(),
                                dataplane_mode: None,
                            });
                        }
                        (
                            "200 OK",
                            serde_json::to_string(&ListRoutesResponse { routes }).unwrap(),
                        )
                    } else if first_line.starts_with("POST /v1/routes/register ") {
                        let req: RegisterRouteRequest = serde_json::from_slice(&body).unwrap();
                        srv_managed
                            .lock()
                            .await
                            .insert(req.route_id.clone(), req.clone());
                        (
                            "200 OK",
                            serde_json::to_string(&RegisterRouteResponse {
                                route_id: req.route_id,
                                local_listen_addr: SocketAddr::from(([127, 0, 0, 1], 44123)),
                                next_hop_addr: req.target_addr,
                                effective_chain: vec!["po0-hk".into(), req.target_node_id],
                                kernel_fastpath: true,
                                direction: req.link_direction,
                                scope: req.network_scope,
                            })
                            .unwrap(),
                        )
                    } else if first_line.starts_with("DELETE /v1/routes/") {
                        let id = first_line
                            .split_whitespace()
                            .nth(1)
                            .unwrap()
                            .trim_start_matches("/v1/routes/")
                            .to_owned();
                        srv_managed.lock().await.remove(&id);
                        (
                            "200 OK",
                            serde_json::to_string(&UnregisterRouteResponse {
                                route_id: id,
                                removed: true,
                            })
                            .unwrap(),
                        )
                    } else {
                        ("200 OK", "{}".into())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });

            let mut cfg = FabricClientConfig::for_socket(&ctrl_sock);
            cfg.business_id = "meshharbor-relay".into();
            let client = FabricClientHandle::detect_and_connect_with_config(cfg)
                .await
                .expect("connect to mock fabricd");
            client.ensure_registered().await.unwrap();

            let mut rx = client.subscribe_route_events().expect("watch receiver");
            let _ = *rx.borrow_and_update();

            // Reconciling with 46 protected foreign routes and 0 local changes MUST NOT
            // trigger spurious route_event_tx notifications (otherwise relay supervisor
            // spins at ~510 Hz bypassing backoff sleep).
            let report = client
                .reconcile_managed_routes(&["mh-bb-", "mh-derp-"], Vec::new())
                .await
                .unwrap();
            assert_eq!(report.failed, 0);
            assert!(
                !rx.has_changed().unwrap(),
                "no-op remove_live_route during scrub_protected_local_state must not wake watchers"
            );

            // Positive control: registering then genuinely removing a live route MUST notify,
            // while removing an already-absent route a second time MUST NOT notify.
            let managed_req = RegisterRouteRequest::udp(
                "meshharbor-relay",
                "mh-bb-testroute01",
                "hyonix-hk",
                "103.131.130.148:3478",
            );
            client
                .reconcile_managed_routes(&["mh-bb-", "mh-derp-"], vec![managed_req])
                .await
                .unwrap();
            assert!(rx.has_changed().unwrap(), "registering a live route must notify");
            let _ = *rx.borrow_and_update();

            client
                .reconcile_managed_routes(&["mh-bb-", "mh-derp-"], Vec::new())
                .await
                .unwrap();
            assert!(rx.has_changed().unwrap(), "removing an existing live route must notify");
            let _ = *rx.borrow_and_update();

            client
                .reconcile_managed_routes(&["mh-bb-", "mh-derp-"], Vec::new())
                .await
                .unwrap();
            assert!(
                !rx.has_changed().unwrap(),
                "steady-state reconcile after removal must not notify"
            );

            client.shutdown().await;
            server.abort();
        }
    }
}
