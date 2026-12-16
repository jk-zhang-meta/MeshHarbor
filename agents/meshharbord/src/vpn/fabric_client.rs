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
use thiserror::Error;

/// HarborFabric control-plane wire protocol version.
pub const PROTOCOL_VERSION: &str = "v1";

/// Default Linux Unix Domain Socket path exposed by `fabricd`.
pub const DEFAULT_SOCKET_PATH: &str = "/run/harbor-fabric/fabricd.sock";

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
    #[serde(default)]
    pub generation: u64,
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
            generation: 0,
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
    pub error: String,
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
}

// ============================================================================
// Unix HTTP/1.1 over UDS transport & live client implementation
// ============================================================================

#[cfg(unix)]
mod unix_impl {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};

    use serde::de::DeserializeOwned;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::UnixStream;
    use tokio::sync::{Mutex, RwLock, watch};
    use tokio::task::JoinHandle;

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
        /// Serializes business registration, route register/unregister, heartbeat route replay,
        /// and shutdown route teardown so concurrent lifecycle operations never race, resurrect
        /// unregistered routes, or orphan routes after `shutdown()`.
        op_lock: Mutex<()>,
        lease: Mutex<LeaseState>,
        tracked_routes: Mutex<HashMap<String, RegisterRouteRequest>>,
        hard_exhausted: AtomicBool,
        last_quota_status: std::sync::RwLock<Option<NodeQuotaStatusResponse>>,
        quota_sync_hook: std::sync::RwLock<Option<QuotaSyncHook>>,
        shutting_down: AtomicBool,
        cancel_tx: watch::Sender<bool>,
        heartbeat_task: std::sync::Mutex<Option<JoinHandle<()>>>,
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

    impl FabricClientInner {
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
            let body = serde_json::to_vec(payload)?;
            exchange_unix(
                &self.config.socket_path,
                self.config.io_timeout,
                method,
                path,
                self.config.auth_token.as_deref(),
                &body,
            )
            .await
        }

        async fn register_business_locked(
            &self,
            replay_routes: bool,
        ) -> Result<RegisterBusinessResponse, FabricClientError> {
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
            let resp: RegisterBusinessResponse = self
                .request_json("POST", "/v1/businesses/register", &req)
                .await?;
            {
                let mut lease = self.lease.lock().await;
                lease.lease_id = Some(resp.lease_id.clone());
                lease.ttl_secs = resp.ttl_secs;
                lease.registered_policy_gen = snap_gen;
            }
            if replay_routes && !self.shutting_down.load(Ordering::Acquire) {
                let routes: Vec<RegisterRouteRequest> = self
                    .tracked_routes
                    .lock()
                    .await
                    .values()
                    .cloned()
                    .collect();
                for route_req in routes {
                    if self.shutting_down.load(Ordering::Acquire) {
                        break;
                    }
                    if let Err(e) = self
                        .request_json::<_, RegisterRouteResponse>(
                            "POST",
                            "/v1/routes/register",
                            &route_req,
                        )
                        .await
                    {
                        tracing::debug!(
                            route_id = %route_req.route_id,
                            error = %e,
                            "fabric_client: failed to replay L4 route after fabricd re-registration"
                        );
                    }
                }
            }
            Ok(resp)
        }

        async fn ensure_registered_locked(
            &self,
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
            self.register_business_locked(false).await
        }

        async fn ensure_registered_inner(
            &self,
        ) -> Result<RegisterBusinessResponse, FabricClientError> {
            let _op = self.op_lock.lock().await;
            self.ensure_registered_locked().await
        }

        async fn delete_route_request(
            &self,
            route_id: &str,
        ) -> Result<UnregisterRouteResponse, FabricClientError> {
            let path = format!("/v1/routes/{route_id}");
            let body = UnregisterRouteRequest {
                business_id: self.config.business_id.clone(),
                route_id: route_id.to_owned(),
            };
            self.request_json("DELETE", &path, &body).await
        }

        async fn heartbeat_once_inner(&self) -> Result<HeartbeatResponse, FabricClientError> {
            let current_lease = { self.lease.lock().await.lease_id.clone() };
            let lease_id = match current_lease {
                Some(id) => id,
                None => self.ensure_registered_inner().await?.lease_id,
            };

            let req = HeartbeatRequest {
                business_id: self.config.business_id.clone(),
                lease_id,
            };
            match self
                .request_json::<_, HeartbeatResponse>("POST", "/v1/businesses/heartbeat", &req)
                .await
            {
                Ok(resp) => {
                    let mut lease = self.lease.lock().await;
                    if lease.lease_id.as_deref() == Some(resp.lease_id.as_str())
                        || lease.lease_id.is_none()
                    {
                        lease.lease_id = Some(resp.lease_id.clone());
                        lease.ttl_secs = resp.ttl_secs;
                    }
                    Ok(resp)
                }
                Err(err)
                    if err.needs_re_register() && !self.shutting_down.load(Ordering::Acquire) =>
                {
                    tracing::info!(
                        error = %err,
                        business_id = %self.config.business_id,
                        "fabric_client: fabricd lost lease (restart or eviction); re-registering"
                    );
                    let fresh = {
                        let _op = self.op_lock.lock().await;
                        if self.shutting_down.load(Ordering::Acquire) {
                            return Err(err);
                        }
                        self.register_business_locked(true).await?
                    };
                    if self.shutting_down.load(Ordering::Acquire) {
                        return Err(FabricClientError::InvalidRequest(
                            "fabric client is shutting down".into(),
                        ));
                    }
                    let retry_req = HeartbeatRequest {
                        business_id: self.config.business_id.clone(),
                        lease_id: fresh.lease_id,
                    };
                    let resp: HeartbeatResponse = self
                        .request_json("POST", "/v1/businesses/heartbeat", &retry_req)
                        .await?;
                    let mut lease = self.lease.lock().await;
                    if lease.lease_id.as_deref() == Some(resp.lease_id.as_str())
                        || lease.lease_id.is_none()
                    {
                        lease.lease_id = Some(resp.lease_id.clone());
                        lease.ttl_secs = resp.ttl_secs;
                    }
                    Ok(resp)
                }
                Err(err) => Err(err),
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
        Some(Arc::new(FabricClientInner {
            config,
            health,
            policy: RwLock::new(PolicyState::default()),
            op_lock: Mutex::new(()),
            lease: Mutex::new(LeaseState::default()),
            tracked_routes: Mutex::new(HashMap::new()),
            hard_exhausted: AtomicBool::new(false),
            last_quota_status: std::sync::RwLock::new(None),
            quota_sync_hook: std::sync::RwLock::new(None),
            shutting_down: AtomicBool::new(false),
            cancel_tx,
            heartbeat_task: std::sync::Mutex::new(None),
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
        inner
            .tracked_routes
            .lock()
            .await
            .insert(route_id.clone(), req);

        // If `shutdown()` began while `POST /v1/routes/register` was in flight, tear the
        // freshly registered route down immediately so it can never be orphaned. Keep it in
        // `tracked_routes` if `DELETE` fails so `shutdown()` retries cleanup once `op_lock` drops.
        if inner.shutting_down.load(Ordering::Acquire) {
            match inner.delete_route_request(&route_id).await {
                Ok(_)
                | Err(FabricClientError::Api {
                    status: 404,
                    ..
                }) => {
                    inner.tracked_routes.lock().await.remove(&route_id);
                }
                Err(e) => {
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
        let res = inner.delete_route_request(route_id).await;
        match &res {
            Ok(_)
            | Err(FabricClientError::Api {
                status: 404,
                ..
            }) => {
                inner.tracked_routes.lock().await.remove(route_id);
            }
            Err(_) => {
                // Keep route in `tracked_routes` so `shutdown()` or a later retry cleans it up.
            }
        }
        res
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
                    changed = cancel_rx.changed() => {
                        if changed.is_err() || *cancel_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(wait_dur) => {}
                }
                if inner_arc.shutting_down.load(Ordering::Acquire) || *cancel_rx.borrow() {
                    break;
                }

                match inner_arc.heartbeat_once_inner().await {
                    Ok(_) => {
                        if let Err(e) = inner_arc.fetch_node_quota_status_inner().await {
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

    pub(super) async fn shutdown_unix(inner: &FabricClientInner) {
        inner.shutting_down.store(true, Ordering::Release);
        inner.cancel_tx.send_replace(true);

        let task = inner
            .heartbeat_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = task {
            let _ = handle.await;
        }

        // Hold `op_lock` across route drain and teardown so no concurrent registration or
        // recovery can register a route after shutdown drains `tracked_routes`.
        let _op = inner.op_lock.lock().await;
        let route_ids: Vec<String> = {
            let mut routes = inner.tracked_routes.lock().await;
            routes.drain().map(|(id, _)| id).collect()
        };

        for route_id in route_ids {
            match inner.delete_route_request(&route_id).await {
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
        let mut ids: Vec<String> = inner.tracked_routes.lock().await.keys().cloned().collect();
        ids.sort();
        ids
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
            serde_json::to_value(CarrierBillingMode::Bidirectional2x).unwrap(),
            "bidirectional2x"
        );
        assert_eq!(
            serde_json::to_value(CarrierBillingMode::EgressOnly).unwrap(),
            "egress_only"
        );
        assert_eq!(heartbeat_interval_for_ttl(60), Duration::from_secs(20));
        assert_eq!(heartbeat_interval_for_ttl(2), Duration::from_secs(1));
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
        }

        impl MockFabricState {
            fn new(expected_token: Option<&str>, lease_ttl_secs: u64) -> Arc<Self> {
                Arc::new(Self {
                    expected_token: expected_token.map(str::to_owned),
                    lease_ttl_secs,
                    ..Self::default()
                })
            }

            async fn simulate_restart(&self) {
                self.businesses.lock().await.clear();
                self.routes.lock().await.clear();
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
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41001)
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
    }
}
