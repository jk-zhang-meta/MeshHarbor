// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Resilient `mh ssh` v2 (`meshharbor-pty@v2`) shared contracts:
//! - [`types`] — v2 protocol constants, `SessionTtl` (`7d`/`forever` + orphan TTL
//!   inheritance), `SessionMetadataV2`, 1-RTT `OpenRequestV2`, `AttachRequestV2`,
//!   tiered warning thresholds (`High`/`Standard`/`Low`), and 6h dedup tracking.
//! - [`catalog`] — pure-Rust crash-safe durable session catalog (`catalog.json` +
//!   BLAKE3-verified `catalog.wal` + `File::lock()`), private `0600` resume secret
//!   storage, ref resolution/disambiguation, and monotonic A/B reconciliation.
//! - [`terminal`] — Agent-TUI-grade pure-Rust `TerminalEngine` (`VtV2TerminalEngine`)
//!   built on `vt100` 0.16 + `vte` 0.15 sideband parsing, DEC/Kitty mode restoration,
//!   OSC 7/133/0/2 metadata sniffing, OSC 52 replay stripping, and 30 Hz flood coalescing.

#![forbid(unsafe_code)]

pub mod catalog;
pub mod terminal;
pub mod types;

pub use catalog::{
    CatalogEntry, CatalogError, CatalogFilter, ReconcileReport, RefCandidate, SessionCatalog,
};
pub use terminal::{
    CoalescedOutput, DecPrivateModes, OutputFloodCoalescer, ShellIntegrationState, TerminalEngine,
    TerminalMetadataHints, VtV2TerminalEngine, suppress_osc52_in_replay,
};
pub use types::{
    AttachRequestV2, AttachRole, CLIENT_CROSS_DEVICE_DETACHED_WARN,
    CLIENT_CROSS_DEVICE_STALE_WARN, CarrierKind, DEFAULT_ATTACH_LEASE_RENEW_SECS,
    DEFAULT_ATTACH_LEASE_SECS, DEFAULT_DETACH_TTL_SECS, DEFAULT_MAX_TTL_SECS, HostResourceSnapshot,
    HostTier, OpenRequestV2, PROTO_VERSION_V2, PersistenceClass, STALE_SESSION_THRESHOLD_MS,
    SUBSYSTEM_NAME_V2, SessionMetadataV2, SessionStateV2, SessionTtl, SessionWarning,
    SessionWarningPolicy, SessionWarningThresholds, WARNING_DEDUP_WINDOW_MS, WarningCode,
    WarningDedupTracker, WarningSeverity, evaluate_client_warnings, evaluate_host_warnings,
};
