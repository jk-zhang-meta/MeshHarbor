// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `mh` library surface.
//!
//! Re-export of `tunnel_core` so consumers of the binary have one
//! import path, plus the CLI-specific helpers used by [`cli`].
//! End-to-end tests in `crates/tests/` drive this lib in-process
//! against a `TestApp`, mirroring how `meshharbord` is driven from
//! `crates/tests/src/remote_control.rs`.

/// The whole `mh` command surface (clap definitions + dispatch).
///
/// Lives in the LIB, not in `main.rs`, so it has two callers: the
/// standalone `mh` binary (tunnel-only hosts) and `meshharbord cli`
/// (daemon hosts, via the `mh` shim). Before P3e lever D the MSI
/// shipped a second full binary for the latter — 22 MiB of which ~92 %
/// duplicated crates the daemon already contains.
pub mod cli;
/// Universal Encrypted Clipboard CLI (`mh clip push|pull|history|status|enable|disable`).
pub mod clipcmd;
pub mod config;
/// Resumable, integrity-verified CLI file transfer (`mh cp`) over MeshHarbor SFTP.
pub mod cpcmd;
/// FR-103 — the tunnel client renews its own token, and the renewal rule
/// `meshharbord` shares.
pub mod credential;
/// Durable `mh exec` v2 CLI (`ls`, `status`, `logs`, `attach`, `cancel`, `--stream`, `--detach`).
pub mod execcmd;
/// Buildx-style Fleet Exec orchestrator & typed Snippets CLI (`mh exec`, `mh snippet`).
pub mod fleet_exec;
pub mod forward;
/// Isolated pre-upgrade daemon compatibility adapter (`legacy_compat`).
pub mod legacy_compat;
/// Shared secret-safe LocalAPI HTTP client helper (`fr135_proxy_guard` compliant).
pub mod local_http;
/// Thin-client read verbs (`status`/`peers`/`flows`) over the daemon LocalAPI.
pub mod localclient;
pub mod mesh;
/// Display names on the CLI: the peers↔devices join and the device-selector
/// rule for `ping` / `exec` / `ssh` (pure; `docs/device-naming.md`).
pub mod names;
/// FR-139 — `mh nvitop` (alias `mh gpu`) fleet GPU viewer, TUI watch, users, and free picker.
pub mod nvitop;
/// Cross-platform encrypted Quick Drop CLI (`mh drop <device> <file_or_text>`).
pub mod quick_drop;
pub mod servicecmd;
pub mod share_sshcmd;
/// Zero-config `~/.ssh/config` and `known_hosts` synchronization (`mh ssh-config`).
pub mod ssh_config;
/// FR-141 — Built-in resumable `mh ssh` client (`meshharbor-pty@v1`), shadow
/// VT100 top-row reconnect overlay, escapes, and local `0600` session store.
pub mod ssh_resume;
/// Agent-style `mh ssh` Mission Control TUI, Replay Player, Two-Tier Search & Handoff.
pub mod ssh_session;
pub mod sshcmd;
pub use crate::sshcmd::ssh_sessions;
/// Shared Apple-inspired terminal UI kit (grapheme width, OSC 11 theme, responsive layout, DEC 2026).
pub mod ui_kit;
pub mod update;
/// Unified Smart Mesh VPN, Game Boost & Exit-Node CLI (`mh vpn`, `mh exit`) over LocalAPI.
pub mod vpncmd;
/// OpenWrt Router LAN per-MAC/IP policy & read-only ShellCrash migration preview (`mh router lan-policy|shellcrash-preview`).
pub mod routercmd;
/// Zero-dependency interactive 7-section terminal menu (`mh menu`, `mh router`, `mh vpn menu`).
pub mod routermenu;
/// Wake-on-LAN CLI (`mh wol`) via same-subnet server relay or local daemon UDP broadcast.
pub mod wolcmd;

pub use tunnel_core::forward as core_forward;
pub use tunnel_core::{auth, mux, policy, signaling, socks5, transport, udp};
