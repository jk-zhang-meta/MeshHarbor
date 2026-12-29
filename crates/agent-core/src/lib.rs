// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Daemon-free agent building blocks (P3e lever E).
//!
//! Everything a THIN client needs to cohabit with the daemon — config
//! load/save, enrollment, machine-id derivation, log files + tailing, the
//! needs-attention sentinel — without any of the daemon's data plane
//! (capture, encode, input, webrtc, overlay). `meshharbord` re-exports
//! each module under its old `crate::` path; the desktop companion depends
//! on this crate directly.
//!
//! Module notes:
//! * [`notify`] carries the sentinel primitives; the rc.53 worker-aware
//!   wrappers stayed in `meshharbord` (they probe the SystemContext
//!   worker role — daemon-only machinery).
//! * [`apps_config`] carries ONLY the `[virtual_desktop_apps]` serde shapes
//!   that [`config::AgentConfig`] embeds; the launch machinery stays in
//!   `meshharbord::apps` and re-exports them.
//! * [`acl`] evaluates over shapes canonical in
//!   `meshharbor_remote_control::models` (where `dst_matches` also lives
//!   since this split).

pub mod acl;
/// Per-destination serialized atomic file writer with unique exclusively created temp files.
pub mod atomic_io;
/// The companion's viewer window on macOS and Linux: which installed
/// Chromium-family browser opens it as an app window, and with what command.
pub mod app_window;
pub mod appdirs;
pub mod apps_config;
/// MeshHarbor 8.0.0 Universal Encrypted Clipboard Sync models, concealed-content
/// guard, SHA-256 loop guard, and bounded 20-item ring buffer.
pub mod clipboard_sync;
/// FR-84 D6 — the companion's login-start registration (Run value, XDG
/// entry), shared so the daemon and the companion spell it identically.
pub mod companion_autostart;
/// Desktop companion singleton version handover (semver comparison, handover
/// decision table, and per-user instance state persistence).
pub mod companion_handover;
pub mod config;
pub mod config_surface;
pub mod crash_recorder;
/// FR-84 D6 — the companion's per-user state (Welcome done, login opt-out).
pub mod desktop_state;
pub mod device_invite;
pub mod device_login;
pub mod device_move;
pub mod enrollment;
/// FR-84 D4 — the `files_dir` validator: shape (shared with the config
/// surface), placement (the SYSTEM/root-inside-the-active-profile rule) and
/// writability, run by the daemon at set time and at every drop.
pub mod files_dir;
/// FR-135 — the one place a native HTTP client is built: no proxy unless the device opted in.
pub mod http_client;
pub mod logging;
pub mod logs_upload;
pub mod machine;
pub mod management;
pub mod management_path;
pub mod notify;
/// Personal account login -> default machine-level (`root` / `SYSTEM`) promotion
/// request IPC, zero-LPE temp file lifecycle, and OS elevation helpers.
pub mod personal_system;
/// MeshHarbor 8.0.0 Private Mesh Port Forward spec & strict loopback validator.
pub mod port_forward;
#[cfg(any(target_os = "macos", test))]
mod privacy_cache;
pub mod profiles;
/// FR-141 — resumable SSH wire protocol (`meshharbor-pty@v1`), daemon↔host
/// local IPC framing (frozen `0x00 Terminate`), stateless HKDF/HMAC resume
/// proofs, byte-offset replay ring, and VT100 snapshot/shadow engine.
pub mod pty_resume;
/// MeshHarbor 8.0.0 Cross-Platform Quick Drop models, path/filename safety,
/// collision-safe allocator, and atomic `.part` + SHA-256 receive session.
pub mod quick_drop;
pub mod recording_dir;
/// MeshHarbor 8.0.0 Unified RoutePlanner for loop-free VPN/TUN + HarborFabric
/// + Dual-Stack IPv4/IPv6 coexistence and pre-existing route restoration.
pub mod route_planner;
/// Shared interactive session wire contracts, request idempotency/cutoff dedup,
/// and continuation-equivalent terminal profile snapshots.
pub mod session;
/// macOS privacy-permission probes. Here rather than in `meshharbord`
/// because the desktop companion needs them too and deliberately does NOT
/// depend on the agent (P3e lever E) — the whole point of that split is that
/// the tray links no transport crates. Re-exported by `meshharbord` under
/// `crate::tcc`, so existing call sites are unchanged.
#[cfg(target_os = "macos")]
pub mod tcc;
/// FR-103 — one enrollment's live agent token, read at the moment of use.
pub mod token_slot;
/// Wave 0B — receiver-authoritative 4 MiB BLAKE3 chunk-tree manifest,
/// exclusive chunk lease coordinator with write-drain fence, and crash-safe
/// dual-end transfer ledger + committed receipts.
pub mod transfer_v2;
pub mod two_factor;
pub mod user_session;
/// MeshHarbor 8.0.0 shared VPN App-Level split tunneling rules & typed
/// revisioned `DeviceVPNService` envelope.
pub mod vpn_policy;
