// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Server-hosted distribution endpoints for GPG-signed custom Mihomo VPN cores
//! (`manifest.json` + `.gz` + `.asc`).
//!
//! Endpoints (mounted under `/api` by `meshharbor-mod-network`):
//! - `GET /api/vpn/core/manifest` — reads & validates `<cores_dir>/manifest.json`
//!   (returns `200 OK` JSON with `Cache-Control: public, max-age=60`, or `404`
//!   JSON when no custom core is hosted on this server).
//! - `GET /api/vpn/core/artifacts/{filename}` — validates `filename` strictly and
//!   streams a regular, non-symlink file (`<= 128 MiB`) from `<cores_dir>` in
//!   bounded 64 KiB chunks with `Content-Type`, `Content-Length`, and
//!   `Cache-Control: public, max-age=3600`.
//!
//! Security boundary:
//! - Matches `meshharbor-mod-fleet`'s `/api/agent/latest-release` and
//!   `/api/agent/artifacts/{tag}/{name}`: read-only public binary artifacts are
//!   served without a user JWT (zero DB hits). The server directory is a delivery
//!   channel, never a trust anchor — `meshharbord` cryptographically verifies
//!   the detached GPG signature (`.asc`) against its pinned release subkey before
//!   extracting any core.
//! - The server strictly validates filenames (`1..=160` ASCII `[A-Za-z0-9._-]`,
//!   no leading `.`, no `..`, `/` or `\`), refuses symlinks and non-regular files
//!   (`symlink_metadata` + Unix `(dev, ino)` verification on open), preserves
//!   verbatim `manifest.json` bytes after validating JSON structure so detached
//!   GPG signatures remain intact, and streams artifacts without buffering full
//!   archives into RAM.

use std::path::{Path, PathBuf};

use axum::{
    body::Body,
    extract::Path as AxumPath,
    http::{StatusCode, header},
    response::Response,
};
use futures::stream;
use meshharbor_core::ApiError;
use tokio::io::AsyncReadExt;

/// Environment variable overriding the VPN core distribution directory.
pub const VPN_CORES_DIR_ENV: &str = "MESHHARBOR__VPN__CORES_DIR";

/// Maximum allowed size of `<cores_dir>/manifest.json` (1 MiB).
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Maximum allowed size of a single streamed VPN core artifact (128 MiB).
pub const MAX_ARTIFACT_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum allowed length of `{filename}` in `/api/vpn/core/artifacts/{filename}`.
pub const MAX_FILENAME_LEN: usize = 160;

/// Streaming read chunk size (64 KiB) so large `.gz` archives are never buffered into RAM.
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

const DEFAULT_CORES_DIRS: [&str; 4] = [
    "/opt/meshharbor/vpn-cores",
    "/etc/meshharbor/vpn-cores",
    "/config/vpn-cores",
    "./config/vpn-cores",
];

/// Locate the server VPN core distribution directory using the canonical search order:
/// 1. `MESHHARBOR__VPN__CORES_DIR` (if non-empty)
/// 2. `/opt/meshharbor/vpn-cores`
/// 3. `/etc/meshharbor/vpn-cores`
/// 4. `/config/vpn-cores`
/// 5. `./config/vpn-cores`
pub fn resolve_cores_dir() -> Option<PathBuf> {
    let env_val = std::env::var(VPN_CORES_DIR_ENV).ok();
    resolve_cores_dir_with(env_val.as_deref(), &DEFAULT_CORES_DIRS)
}

fn resolve_cores_dir_with(env_override: Option<&str>, fallbacks: &[&str]) -> Option<PathBuf> {
    if let Some(raw) = env_override {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            return p.is_dir().then_some(p);
        }
    }
    fallbacks.iter().map(PathBuf::from).find(|p| p.is_dir())
}

/// Strictly validate an artifact `{filename}` parameter:
/// - `1..=160` ASCII characters
/// - only `[A-Za-z0-9._-]`
/// - must NOT start with `.`
/// - must NOT contain `..`, `/` or `\`
pub fn validate_artifact_filename(filename: &str) -> Result<(), ApiError> {
    let valid = !filename.is_empty()
        && filename.len() <= MAX_FILENAME_LEN
        && !filename.starts_with('.')
        && !filename.contains("..")
        && !filename.contains('/')
        && !filename.contains('\\')
        && filename
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid {
        return Err(ApiError::BadRequest(
            "invalid VPN core artifact filename".into(),
        ));
    }
    Ok(())
}

fn content_type_for(filename: &str) -> &'static str {
    if filename.ends_with(".gz") {
        "application/gzip"
    } else if filename.ends_with(".json") {
        "application/json"
    } else if filename.ends_with(".asc") {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

async fn open_regular_file(
    dir: &Path,
    filename: &str,
    max_bytes: u64,
    not_found_msg: &'static str,
    too_large_msg: &'static str,
) -> Result<(tokio::fs::File, u64), ApiError> {
    let path = dir.join(filename);
    if path.parent() != Some(dir) {
        return Err(ApiError::BadRequest(
            "invalid VPN core artifact filename".into(),
        ));
    }
    let lmeta = tokio::fs::symlink_metadata(&path)
        .await
        .map_err(|_| ApiError::NotFound(not_found_msg.into()))?;
    if !lmeta.file_type().is_file() {
        return Err(ApiError::NotFound(not_found_msg.into()));
    }
    if lmeta.len() > max_bytes {
        return Err(ApiError::Internal(too_large_msg.into()));
    }

    let file = tokio::fs::File::open(&path)
        .await
        .map_err(|_| ApiError::NotFound(not_found_msg.into()))?;
    let fmeta = file
        .metadata()
        .await
        .map_err(|_| ApiError::NotFound(not_found_msg.into()))?;
    if !fmeta.file_type().is_file() {
        return Err(ApiError::NotFound(not_found_msg.into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (lmeta.dev(), lmeta.ino()) != (fmeta.dev(), fmeta.ino()) {
            return Err(ApiError::NotFound(not_found_msg.into()));
        }
    }
    let len = fmeta.len();
    if len > max_bytes {
        return Err(ApiError::Internal(too_large_msg.into()));
    }
    Ok((file, len))
}

async fn serve_manifest_from_dir(dir: Option<&Path>) -> Result<Response, ApiError> {
    let Some(dir) = dir else {
        return Err(ApiError::NotFound(
            "no custom VPN core hosted on this server".into(),
        ));
    };
    let (file, expected_len) = open_regular_file(
        dir,
        "manifest.json",
        MAX_MANIFEST_BYTES,
        "no custom VPN core hosted on this server",
        "VPN core manifest exceeds maximum allowed size",
    )
    .await?;

    let mut buf = Vec::with_capacity((expected_len as usize).min(MAX_MANIFEST_BYTES as usize));
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut buf)
        .await
        .map_err(|e| ApiError::Internal(format!("failed to read VPN core manifest: {e}")))?;
    if buf.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(ApiError::Internal(
            "VPN core manifest exceeds maximum allowed size".into(),
        ));
    }
    let parsed: serde_json::Value = serde_json::from_slice(&buf)
        .map_err(|_| ApiError::Internal("VPN core manifest is not valid JSON".into()))?;
    if !parsed.is_object() {
        return Err(ApiError::Internal(
            "VPN core manifest must be a JSON object".into(),
        ));
    }

    let content_len = buf.len();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, content_len)
        .header(header::CACHE_CONTROL, "public, max-age=60")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from(buf))
        .map_err(|_| ApiError::Internal("failed to build VPN core manifest response".into()))
}

async fn serve_artifact_from_dir(dir: Option<&Path>, filename: &str) -> Result<Response, ApiError> {
    validate_artifact_filename(filename)?;
    let Some(dir) = dir else {
        return Err(ApiError::NotFound(
            "no custom VPN core hosted on this server".into(),
        ));
    };
    let (file, expected_len) = open_regular_file(
        dir,
        filename,
        MAX_ARTIFACT_BYTES,
        "VPN core artifact not found",
        "VPN core artifact exceeds 128 MiB limit",
    )
    .await?;

    let chunks = stream::try_unfold((file, 0u64), move |(mut file, seen)| async move {
        let remaining = expected_len.saturating_sub(seen);
        let chunk_cap = remaining
            .saturating_add(1)
            .min(STREAM_CHUNK_BYTES as u64) as usize;
        let mut buf = vec![0u8; chunk_cap];
        let n = file.read(&mut buf).await?;
        if n == 0 {
            if seen != expected_len {
                return Err(std::io::Error::other(
                    "VPN core artifact truncated while streaming",
                ));
            }
            return Ok(None);
        }
        let total = seen
            .checked_add(n as u64)
            .ok_or_else(|| std::io::Error::other("VPN core artifact size overflow"))?;
        if total > MAX_ARTIFACT_BYTES || total > expected_len {
            return Err(std::io::Error::other(
                "VPN core artifact grew beyond declared Content-Length",
            ));
        }
        buf.truncate(n);
        Ok(Some((axum::body::Bytes::from(buf), (file, total))))
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type_for(filename))
        .header(header::CONTENT_LENGTH, expected_len)
        .header(header::CACHE_CONTROL, "public, max-age=3600")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from_stream(chunks))
        .map_err(|_| ApiError::Internal("failed to build VPN core artifact response".into()))
}

/// `GET /api/vpn/core/manifest`
pub async fn get_manifest() -> Result<Response, ApiError> {
    let dir = resolve_cores_dir();
    serve_manifest_from_dir(dir.as_deref()).await
}

/// `GET /api/vpn/core/artifacts/{filename}`
pub async fn get_artifact(AxumPath(filename): AxumPath<String>) -> Result<Response, ApiError> {
    validate_artifact_filename(&filename)?;
    let dir = resolve_cores_dir();
    serve_artifact_from_dir(dir.as_deref(), &filename).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("mh-vpn-cores-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn read_body(resp: Response) -> Vec<u8> {
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec()
    }

    #[tokio::test]
    async fn manifest_returns_validated_verbatim_json_and_cache_control() {
        let dir = TempDir::new();
        let raw_manifest = "{\n  \"version\": \"1.19.10-mh1\",\n  \"artifacts\": {\n    \"linux-amd64\": \"mihomo-linux-amd64.gz\"\n  }\n}\n";
        std::fs::write(dir.path().join("manifest.json"), raw_manifest).unwrap();

        let resp = serve_manifest_from_dir(Some(dir.path())).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=60"
        );
        assert_eq!(
            resp.headers().get(header::CONTENT_LENGTH).unwrap(),
            &raw_manifest.len().to_string()
        );
        let body = read_body(resp).await;
        assert_eq!(body, raw_manifest.as_bytes());
    }

    #[tokio::test]
    async fn manifest_rejects_invalid_json_or_non_object() {
        let dir = TempDir::new();
        std::fs::write(dir.path().join("manifest.json"), b"{not valid json").unwrap();
        let err = serve_manifest_from_dir(Some(dir.path()))
            .await
            .unwrap_err();
        assert_eq!(err.into_response().status(), StatusCode::INTERNAL_SERVER_ERROR);

        std::fs::write(dir.path().join("manifest.json"), b"[1, 2, 3]").unwrap();
        let err = serve_manifest_from_dir(Some(dir.path()))
            .await
            .unwrap_err();
        assert_eq!(err.into_response().status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn artifacts_stream_gz_asc_and_json_with_headers() {
        let dir = TempDir::new();
        // > 2 * STREAM_CHUNK_BYTES (192 KiB + 17 bytes) to exercise multi-chunk streaming.
        let gz_bytes: Vec<u8> = (0..(192 * 1024 + 17))
            .map(|i| ((i * 31 + 7) % 251) as u8)
            .collect();
        let asc_bytes = b"-----BEGIN PGP SIGNATURE-----\nfake-sig\n-----END PGP SIGNATURE-----\n";
        let manifest_bytes = br#"{"version":"1.19.10"}"#;

        std::fs::write(dir.path().join("mihomo-linux-amd64.gz"), &gz_bytes).unwrap();
        std::fs::write(dir.path().join("mihomo-linux-amd64.gz.asc"), asc_bytes).unwrap();
        std::fs::write(dir.path().join("manifest.json"), manifest_bytes).unwrap();

        let gz_resp = serve_artifact_from_dir(Some(dir.path()), "mihomo-linux-amd64.gz")
            .await
            .unwrap();
        assert_eq!(gz_resp.status(), StatusCode::OK);
        assert_eq!(
            gz_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/gzip"
        );
        assert_eq!(
            gz_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=3600"
        );
        assert_eq!(
            gz_resp.headers().get(header::CONTENT_LENGTH).unwrap(),
            &gz_bytes.len().to_string()
        );
        assert_eq!(read_body(gz_resp).await, gz_bytes);

        let asc_resp = serve_artifact_from_dir(Some(dir.path()), "mihomo-linux-amd64.gz.asc")
            .await
            .unwrap();
        assert_eq!(asc_resp.status(), StatusCode::OK);
        assert_eq!(
            asc_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            asc_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=3600"
        );
        assert_eq!(
            asc_resp.headers().get(header::CONTENT_LENGTH).unwrap(),
            &asc_bytes.len().to_string()
        );
        assert_eq!(read_body(asc_resp).await, asc_bytes);

        let json_resp = serve_artifact_from_dir(Some(dir.path()), "manifest.json")
            .await
            .unwrap();
        assert_eq!(json_resp.status(), StatusCode::OK);
        assert_eq!(
            json_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert_eq!(read_body(json_resp).await, manifest_bytes);
    }

    #[tokio::test]
    async fn path_traversal_dotfiles_and_invalid_filenames_return_400() {
        let dir = TempDir::new();
        std::fs::write(dir.path().join(".secret"), b"nope").unwrap();

        let too_long = "a".repeat(MAX_FILENAME_LEN + 1);
        let bad_names = [
            "",
            ".",
            "..",
            ".secret",
            ".manifest.json",
            "../etc/passwd",
            "foo..bar.gz",
            "a/b.gz",
            "a\\b.gz",
            "foo bar.gz",
            "foo%2fbar.gz",
            "foo+bar.gz",
            too_long.as_str(),
        ];
        for name in bad_names {
            let err = serve_artifact_from_dir(Some(dir.path()), name)
                .await
                .unwrap_err();
            let resp = err.into_response();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "expected 400 for filename {name:?}"
            );
        }

        // Exact max length is syntactically valid and resolves to 404 when absent.
        let max_len_name = "a".repeat(MAX_FILENAME_LEN);
        let err = serve_artifact_from_dir(Some(dir.path()), &max_len_name)
            .await
            .unwrap_err();
        assert_eq!(err.into_response().status(), StatusCode::NOT_FOUND);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlinks_and_directories_are_rejected_with_404() {
        let dir = TempDir::new();
        let outside = TempDir::new();
        let secret = outside.path().join("secret.json");
        std::fs::write(&secret, br#"{"secret":true}"#).unwrap();

        std::os::unix::fs::symlink(&secret, dir.path().join("manifest.json")).unwrap();
        std::os::unix::fs::symlink(&secret, dir.path().join("mihomo-linux-amd64.gz")).unwrap();
        std::fs::create_dir_all(dir.path().join("nested-dir.gz")).unwrap();

        let manifest_err = serve_manifest_from_dir(Some(dir.path()))
            .await
            .unwrap_err();
        assert_eq!(manifest_err.into_response().status(), StatusCode::NOT_FOUND);

        let symlink_err = serve_artifact_from_dir(Some(dir.path()), "mihomo-linux-amd64.gz")
            .await
            .unwrap_err();
        assert_eq!(symlink_err.into_response().status(), StatusCode::NOT_FOUND);

        let dir_err = serve_artifact_from_dir(Some(dir.path()), "nested-dir.gz")
            .await
            .unwrap_err();
        assert_eq!(dir_err.into_response().status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn missing_cores_dir_or_files_return_graceful_404_json() {
        let manifest_resp = serve_manifest_from_dir(None)
            .await
            .unwrap_err()
            .into_response();
        assert_eq!(manifest_resp.status(), StatusCode::NOT_FOUND);
        let body: serde_json::Value = serde_json::from_slice(&read_body(manifest_resp).await).unwrap();
        assert_eq!(body["error"], "not_found");

        let artifact_resp = serve_artifact_from_dir(None, "mihomo-linux-amd64.gz")
            .await
            .unwrap_err()
            .into_response();
        assert_eq!(artifact_resp.status(), StatusCode::NOT_FOUND);
        let body: serde_json::Value = serde_json::from_slice(&read_body(artifact_resp).await).unwrap();
        assert_eq!(body["error"], "not_found");

        // Existing but empty directory also returns graceful 404 JSON.
        let empty = TempDir::new();
        let err = serve_manifest_from_dir(Some(empty.path()))
            .await
            .unwrap_err();
        assert_eq!(err.into_response().status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn oversized_file_is_rejected() {
        let dir = TempDir::new();
        std::fs::write(dir.path().join("oversized.gz"), vec![0u8; 32]).unwrap();
        let err = open_regular_file(
            dir.path(),
            "oversized.gz",
            16,
            "not found",
            "too large",
        )
        .await
        .unwrap_err();
        assert_eq!(err.into_response().status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn directory_resolution_order_respects_env_override_and_fallbacks() {
        let env_dir = TempDir::new();
        let fb1 = TempDir::new();
        let fb2 = TempDir::new();
        let missing = env_dir.path().join("does-not-exist");

        let fallbacks = [
            missing.to_str().unwrap(),
            fb1.path().to_str().unwrap(),
            fb2.path().to_str().unwrap(),
        ];

        // Non-empty env override wins over existing fallbacks.
        assert_eq!(
            resolve_cores_dir_with(env_dir.path().to_str(), &fallbacks),
            Some(env_dir.path().to_path_buf())
        );

        // Non-empty env override pointing to a missing dir returns None (never falls back).
        assert_eq!(
            resolve_cores_dir_with(missing.to_str(), &fallbacks),
            None
        );

        // Empty/whitespace env falls through to the first existing fallback in order.
        assert_eq!(
            resolve_cores_dir_with(Some("   "), &fallbacks),
            Some(fb1.path().to_path_buf())
        );
        assert_eq!(
            resolve_cores_dir_with(None, &fallbacks),
            Some(fb1.path().to_path_buf())
        );

        // No existing fallback returns None.
        assert_eq!(
            resolve_cores_dir_with(None, &[missing.to_str().unwrap()]),
            None
        );
    }
}
