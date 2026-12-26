//! MeshHarbor Mobile Core (`meshharbor-mobile-core`).
//!
//! Strictly separates the lightweight WebRTC-free VPN/Overlay/Auth/SSH core (`vpn-core`,
//! safe for iOS `NEPacketTunnelProvider` Jetsam limits) from the optional `rc-webrtc`
//! remote-view/host module (linked only into Android app and iOS Main App / Broadcast).

pub mod auth;
pub mod clipboard;
pub mod config;
pub mod control;
pub mod error;
pub mod ffi;
pub mod overlay;
pub mod overlay_netstack;
pub mod quickdrop;
pub mod sftp;
pub mod ssh;
pub mod types;
pub mod vpn;
pub mod vpn_v8;

#[cfg(feature = "android-jni")]
pub mod jni_bridge;

#[cfg(feature = "rc-webrtc")]
pub mod rc;
