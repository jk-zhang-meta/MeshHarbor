// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Error types for `meshharbor-rc-viewer-core`.

use thiserror::Error;

use crate::decode::DecodeError;

#[derive(Debug, Error)]
pub enum ViewerError {
    #[error("invalid viewer configuration: {0}")]
    InvalidConfig(String),

    #[error("signaling error: {0}")]
    Signaling(String),

    #[error("transport error: {0}")]
    Transport(String),

    #[error("data channel error: {0}")]
    DataChannel(String),

    #[error("decode error: {0}")]
    Decode(#[from] DecodeError),

    #[error("clipboard error: {0}")]
    Clipboard(String),

    #[error("OS clipboard bridge unsupported: {0}")]
    ClipboardUnsupported(String),

    #[error("input error: {0}")]
    Input(String),

    #[error("viewer session cancelled")]
    Cancelled,

    #[error("operation timed out: {0}")]
    Timeout(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, ViewerError>;
