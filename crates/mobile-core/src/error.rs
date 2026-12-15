//! Unified error types for `meshharbor-mobile-core`.

use serde_json::{Value, json};
use thiserror::Error;

/// Crate-wide result alias shared across mobile core, VPN, and WebRTC lanes.
pub type Result<T> = std::result::Result<T, MobileError>;

/// Structured error enum for mobile core operations and JSON-RPC / FFI bridging.
#[derive(Debug, Error)]
pub enum MobileError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("authentication error: {0}")]
    Auth(String),

    #[error("network error: {0}")]
    Network(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("ssh error: {0}")]
    Ssh(String),

    #[error("sftp error: {0}")]
    Sftp(String),

    #[error("overlay error: {0}")]
    Overlay(String),

    #[error("vpn error: {0}")]
    Vpn(String),

    #[error("remote control error: {0}")]
    Rc(String),

    #[error("socket protection refused by platform (fail-closed)")]
    SocketProtectRefused,

    #[error("two-factor authentication required ({code}): {message}")]
    TwoFactorRequired { code: String, message: String },

    #[error("not supported: {0}")]
    NotSupported(String),

    #[error("timeout: {0}")]
    Timeout(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("yaml error: {0}")]
    Yaml(#[from] serde_yaml::Error),

    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("url parse error: {0}")]
    Url(#[from] url::ParseError),

    #[error("{0}")]
    Other(String),
}

impl MobileError {
    /// Stable machine-readable error code for Kotlin/Swift callers.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidArgument(_) => "invalid_argument",
            Self::Config(_) => "config_error",
            Self::Auth(_) => "auth_error",
            Self::Network(_) => "network_error",
            Self::Protocol(_) => "protocol_error",
            Self::Crypto(_) => "crypto_error",
            Self::Ssh(_) => "ssh_error",
            Self::Sftp(_) => "sftp_error",
            Self::Overlay(_) => "overlay_error",
            Self::Vpn(_) => "vpn_error",
            Self::Rc(_) => "rc_error",
            Self::SocketProtectRefused => "socket_protect_refused",
            Self::TwoFactorRequired { .. } => "two_factor_required",
            Self::NotSupported(_) => "not_supported",
            Self::Timeout(_) => "timeout",
            Self::Io(_) => "io_error",
            Self::Json(_) => "json_error",
            Self::Yaml(_) => "yaml_error",
            Self::Http(_) => "http_error",
            Self::Url(_) => "url_error",
            Self::Other(_) => "internal_error",
        }
    }

    /// Serialize into the canonical JSON-RPC error envelope.
    pub fn to_json_envelope(&self) -> Value {
        match self {
            Self::TwoFactorRequired { code, message } => json!({
                "ok": false,
                "error": {
                    "code": self.code(),
                    "message": message,
                    "two_factor": code,
                }
            }),
            _ => json!({
                "ok": false,
                "error": {
                    "code": self.code(),
                    "message": self.to_string(),
                }
            }),
        }
    }
}

impl From<anyhow::Error> for MobileError {
    fn from(err: anyhow::Error) -> Self {
        Self::Other(err.to_string())
    }
}

impl From<String> for MobileError {
    fn from(msg: String) -> Self {
        Self::Other(msg)
    }
}

impl From<&str> for MobileError {
    fn from(msg: &str) -> Self {
        Self::Other(msg.to_string())
    }
}
