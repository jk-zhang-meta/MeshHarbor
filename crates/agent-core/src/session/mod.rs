// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Shared session control-plane wire contracts, operation-scoped idempotency &
//! cutoff deduplication, and continuation-equivalent terminal profile capture
//! and restoration.

#![forbid(unsafe_code)]

pub mod contracts;
pub mod dedup;
pub mod terminal_profile;

pub use contracts::*;
pub use dedup::*;
pub use terminal_profile::*;
