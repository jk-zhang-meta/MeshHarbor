//! Shared types & callback traits across `mobile-core` modules.
//!
//! Core VPN/routing types are re-exported directly from `meshharbor-vpn-core`
//! while preserving 100% FFI/JNI/iOS backward compatibility (including mobile's
//! 2-variant [`MemoryProfile`]).

use serde::{Deserialize, Serialize};

pub use meshharbor_vpn_core::types::{
    EngineStatusSnapshot, ExitNodeCandidate, Ipv6Policy, MeshFlowClientAuth, NoopProtector,
    NoopSocketBinder, OverlayBridge, RouteMode, SelectedPathSummary, SharedOverlayBridge,
    SharedSocketBinder, SharedSocketProtector, SocketBinder, SocketProtector, TargetAddr,
    TransportCaps, VpnStartConfig, binder_from_protector,
};

/// Mobile host OS discriminator (maps to `remote_control::models::OsKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobileOs {
    Android,
    Ios,
}

impl MobileOs {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Android => "android",
            Self::Ios => "ios",
        }
    }
}

/// Mobile memory budget profile (strictly enforces iOS NEPacketTunnelProvider <50 MiB ceiling).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryProfile {
    /// Android VpnService (generous heap, higher flow concurrency).
    Android,
    /// iOS NetworkExtension (strict Jetsam budget, <= 128 flows, 8 KiB per-socket buffers).
    IosExtension,
}

impl From<MemoryProfile> for meshharbor_vpn_core::types::MemoryProfile {
    fn from(value: MemoryProfile) -> Self {
        match value {
            MemoryProfile::Android => Self::Android,
            MemoryProfile::IosExtension => Self::IosExtension,
        }
    }
}

impl MemoryProfile {
    pub fn max_tcp_flows(self) -> usize {
        meshharbor_vpn_core::types::MemoryProfile::from(self).max_tcp_flows()
    }

    pub fn max_udp_flows(self) -> usize {
        meshharbor_vpn_core::types::MemoryProfile::from(self).max_udp_flows()
    }

    pub fn tcp_socket_buf_bytes(self) -> usize {
        meshharbor_vpn_core::types::MemoryProfile::from(self).tcp_socket_buf_bytes()
    }

    pub fn fake_ip_capacity(self) -> usize {
        meshharbor_vpn_core::types::MemoryProfile::from(self).fake_ip_capacity()
    }
}

/// Dual-identity credentials persisted in OS Keystore / Keychain (Codex P0-1).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccountProfile {
    pub id: String,
    pub label: String,
    pub server_url: String,
    pub email: Option<String>,
    pub user_id: Option<String>,
    pub tenant_id: Option<String>,
    /// User-role session (`purpose = "enrollment_and_user_session"`).
    /// Used for viewing PCs, SSH grants, listing devices/services/exit-nodes/GPU.
    pub user_access_token: Option<String>,
    pub user_refresh_token: Option<String>,
    /// Agent-role identity (this mobile device enrolled as a MeshHarbor node).
    /// Used ONLY by the single agent WS owner (Overlay/WireGuard/DERP + Android/iOS host).
    pub agent_id: Option<String>,
    pub agent_token: Option<String>,
    pub machine_id: String,
    pub device_name: String,
    pub is_invite_only: bool,
    pub invite_id: Option<String>,
    pub invite_access_until_ms: Option<i64>,
    pub wg_private_key_b64: Option<String>,
}

/// Configuration for Android/iOS remote host (`rc-webrtc` feature).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RcHostConfig {
    pub os: MobileOs,
    pub width_px: u32,
    pub height_px: u32,
    /// MUST be `false` on iOS; on Android true only when AccessibilityService is explicitly enabled.
    pub allow_input: bool,
}

/// Configuration for mobile view-only PC viewer (`rc-webrtc` feature).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RcViewerConfig {
    pub server_url: String,
    pub user_access_token: String,
    pub tenant_id: String,
    pub target_agent_id: String,
    /// Explicit audio flag (must set BOTH Permissions::AUDIO and audio_enabled: true).
    pub audio_enabled: bool,
    /// Optional explicit account-to-device share grant ID (`M3`/`M8`) forwarded
    /// verbatim on `rc:session.request` when viewing a device shared by another account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_grant_id: Option<String>,
}

/// Meeting-style annotation message sent over `"control"` DC in `VIEW`-only sessions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnnotateCommand {
    /// `"laser"` | `"stroke"` | `"circle"` | `"clear"`
    pub kind: String,
    /// Hex color, e.g. `"#FF3B30"`
    #[serde(default = "default_annotate_color")]
    pub color: String,
    /// Normalized `[x, y]` coordinates in `0.0..=1.0`, bounded to <= 64 points.
    #[serde(default)]
    pub points: Vec<[f32; 2]>,
    /// Auto-fade TTL in milliseconds, clamped to `500..=8000`.
    #[serde(default = "default_annotate_ttl")]
    pub ttl_ms: u32,
}

fn default_annotate_color() -> String {
    "#FF3B30".to_string()
}

fn default_annotate_ttl() -> u32 {
    4000
}
