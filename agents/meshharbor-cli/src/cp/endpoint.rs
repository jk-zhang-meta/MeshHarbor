// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Endpoint parsing (`local`, `-`, `[user@]device:path`, `[user@][ipv6]:path`)
//! and remote/local path manipulation helpers for `mh cp`.

use std::path::PathBuf;

use anyhow::{Result, bail};

use crate::sshcmd::home_relative;

/// Parsed remote endpoint `[user@]device:path` or `[user@][ipv6]:path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEndpoint {
    pub user: Option<String>,
    pub device: String,
    /// Home-relative or absolute remote path (`~` / `~/` expanded).
    pub path: String,
    /// Original raw path portion after `:` (used to preserve trailing `/` intent).
    pub raw_path: String,
}

/// A parsed CLI path operand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// Local filesystem path (preserving raw string for trailing-slash / glob inspection).
    Local { path: PathBuf, raw: String },
    /// Remote device SFTP path.
    Remote(RemoteEndpoint),
    /// Standard input (when source) or standard output (when destination): `-`.
    Stdio,
}

impl Endpoint {
    pub fn is_remote(&self) -> bool {
        matches!(self, Self::Remote(_))
    }

    pub fn is_local(&self) -> bool {
        matches!(self, Self::Local { .. })
    }

    pub fn is_stdio(&self) -> bool {
        matches!(self, Self::Stdio)
    }

    pub fn as_remote(&self) -> Option<&RemoteEndpoint> {
        match self {
            Self::Remote(r) => Some(r),
            _ => None,
        }
    }

    pub fn has_trailing_sep(&self) -> bool {
        match self {
            Self::Local { raw, .. } => raw.ends_with('/') || raw.ends_with('\\'),
            Self::Remote(r) => r.raw_path.ends_with('/') || r.raw_path.ends_with('\\'),
            Self::Stdio => false,
        }
    }
}

/// Returns `true` when `raw` starts with a Windows drive prefix (`C:\...` or `C:/...`,
/// or `C:...` on Windows hosts) so it is never misparsed as `<device>:<path>`.
pub fn is_windows_drive_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if bytes.len() >= 3 && (bytes[2] == b'/' || bytes[2] == b'\\') {
            return true;
        }
        if cfg!(windows) {
            return true;
        }
    }
    false
}

/// Parse an operand into [`Endpoint`].
///
/// Rules:
/// - `"-"` -> `Endpoint::Stdio`
/// - Windows drive letters (`C:\...`, `C:/...`), UNC (`\\...`), leading `:`,
///   or any `/` / `\` appearing before `:` -> `Endpoint::Local`
/// - `[user@][ipv6]:path` or `[ipv6]:path` -> `Endpoint::Remote`
/// - `[user@]device:path` -> `Endpoint::Remote`
pub fn parse_endpoint(raw: &str) -> Result<Endpoint> {
    if raw == "-" {
        return Ok(Endpoint::Stdio);
    }
    if raw.is_empty() {
        bail!("empty path operand");
    }
    if is_windows_drive_path(raw) || raw.starts_with(r"\\") || raw.starts_with(':') {
        return Ok(Endpoint::Local {
            path: PathBuf::from(raw),
            raw: raw.to_string(),
        });
    }

    // Check `[ipv6]:path` or `user@[ipv6]:path`.
    if let Some((before_at, after_at)) = raw.split_once('@') {
        if !before_at.contains('/')
            && !before_at.contains('\\')
            && !before_at.contains(':')
            && let Some(rest) = after_at.strip_prefix('[')
            && let Some((inside, after_bracket)) = rest.split_once(']')
            && let Some(rpath) = after_bracket.strip_prefix(':')
        {
            if before_at.is_empty() {
                bail!("{raw:?}: empty username before '@'");
            }
            if inside.is_empty() {
                bail!("{raw:?}: empty host inside brackets");
            }
            return Ok(Endpoint::Remote(RemoteEndpoint {
                user: Some(before_at.to_string()),
                device: inside.to_string(),
                path: home_relative(rpath),
                raw_path: rpath.to_string(),
            }));
        }
    } else if let Some(rest) = raw.strip_prefix('[')
        && let Some((inside, after_bracket)) = rest.split_once(']')
        && let Some(rpath) = after_bracket.strip_prefix(':')
    {
        if inside.is_empty() {
            bail!("{raw:?}: empty host inside brackets");
        }
        return Ok(Endpoint::Remote(RemoteEndpoint {
            user: None,
            device: inside.to_string(),
            path: home_relative(rpath),
            raw_path: rpath.to_string(),
        }));
    }

    // Standard `[user@]device:path` or qualified `[user@]<qualifier>/<device>:path`
    // (including email-qualified `alice@example.org/device:path` and `<tid>/<aid>:path`).
    if let Some(colon) = raw.find(':') {
        let before = &raw[..colon];
        let valid_single_slash_qualified = before.contains('/')
            && !before.starts_with('/')
            && !before.starts_with('.')
            && !before.starts_with('~')
            && before.split_once('/').is_some_and(|(left, right)| {
                !left.is_empty()
                    && !right.is_empty()
                    && !right.contains('/')
                    && !right.contains('@')
                    && left != "."
                    && left != ".."
                    && right != "."
                    && right != ".."
                    && !left
                        .bytes()
                        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            });
        if !before.is_empty() && !before.contains('\\') && (!before.contains('/') || valid_single_slash_qualified) {
            let rpath = &raw[colon + 1..];
            let (user, device) = if valid_single_slash_qualified {
                let (qual, _) = before.split_once('/').expect("verified single slash");
                if let Some((first_user, rest_qual)) = qual.split_once('@') {
                    if first_user.is_empty() {
                        bail!("{raw:?}: empty username before '@'");
                    }
                    if rest_qual.contains('@') {
                        // `root@alice@example.org/device:path`
                        (
                            Some(first_user.to_string()),
                            before[first_user.len() + 1..].to_string(),
                        )
                    } else if rest_qual.contains('.') {
                        // `alice@example.org/device:path` (owner email qualifier)
                        (None, before.to_string())
                    } else {
                        // `root@owner/device:path`
                        (
                            Some(first_user.to_string()),
                            before[first_user.len() + 1..].to_string(),
                        )
                    }
                } else {
                    (None, before.to_string())
                }
            } else if let Some((u, d)) = before.split_once('@') {
                if u.is_empty() {
                    bail!("{raw:?}: empty username before '@'");
                }
                if d.is_empty() {
                    bail!("{raw:?}: empty device name after '@'");
                }
                (Some(u.to_string()), d.to_string())
            } else {
                (None, before.to_string())
            };
            return Ok(Endpoint::Remote(RemoteEndpoint {
                user,
                device,
                path: home_relative(rpath),
                raw_path: rpath.to_string(),
            }));
        }
    }

    Ok(Endpoint::Local {
        path: PathBuf::from(raw),
        raw: raw.to_string(),
    })
}

/// Join a remote SFTP directory and a child entry name cleanly.
pub fn remote_join(dir: &str, name: &str) -> String {
    let name_clean = name.trim_start_matches('/');
    if dir.is_empty() || dir == "." {
        name_clean.to_string()
    } else if dir == "/" {
        format!("/{name_clean}")
    } else if dir.ends_with('/') {
        format!("{dir}{name_clean}")
    } else {
        format!("{dir}/{name_clean}")
    }
}

/// Split a remote path into `(parent, leaf_name)`.
pub fn remote_parent_and_name(path: &str) -> (&str, &str) {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return ("/", "");
    }
    match trimmed.rsplit_once('/') {
        Some(("", name)) => ("/", name),
        Some((parent, name)) => (parent, name),
        None => ("", trimmed),
    }
}

/// Returns `true` if `s` contains unescaped shell-style glob metacharacters.
pub fn has_glob_meta(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'*' | b'?' => return true,
            b'[' => {
                // Only treat `[` as glob if a matching `]` follows.
                if bytes[i + 1..].contains(&b']') {
                    return true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Split a path containing glob metacharacters into `(literal_dir_prefix, pattern_tail)`.
///
/// For example:
/// - `"/var/log/*.log"` -> `("/var/log", "*.log")`
/// - `"data/**/model-*.pt"` -> `("data", "**/model-*.pt")`
/// - `"*.txt"` -> `("", "*.txt")`
/// - `"/a/b/c"` -> `("/a/b/c", "")`
pub fn split_glob_prefix(path: &str) -> (String, String) {
    let norm = path.replace('\\', "/");
    let leading_slash = norm.starts_with('/');
    let segments: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    let first_glob = segments
        .iter()
        .position(|seg| has_glob_meta(seg))
        .unwrap_or(segments.len());

    let prefix_segs = &segments[..first_glob];
    let tail_segs = &segments[first_glob..];
    let prefix = if prefix_segs.is_empty() {
        if leading_slash {
            "/".to_string()
        } else {
            String::new()
        }
    } else if leading_slash {
        format!("/{}", prefix_segs.join("/"))
    } else {
        prefix_segs.join("/")
    };
    let tail = tail_segs.join("/");
    (prefix, tail)
}

/// Normalize a relative path using forward slashes and stripping leading/trailing `/`.
pub fn normalize_rel_path(rel: &str) -> String {
    rel.replace('\\', "/")
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_drives_as_local_on_all_platforms() {
        assert!(matches!(
            parse_endpoint(r"C:\Users\alice\data.bin").unwrap(),
            Endpoint::Local { .. }
        ));
        assert!(matches!(
            parse_endpoint("D:/models/weights.safetensors").unwrap(),
            Endpoint::Local { .. }
        ));
        assert!(matches!(
            parse_endpoint(r"\\server\share\file.txt").unwrap(),
            Endpoint::Local { .. }
        ));
    }

    #[test]
    fn parses_stdio_and_local_colons() {
        assert_eq!(parse_endpoint("-").unwrap(), Endpoint::Stdio);
        assert!(matches!(
            parse_endpoint("./foo:bar.txt").unwrap(),
            Endpoint::Local { .. }
        ));
        assert!(matches!(
            parse_endpoint(":leading-colon.txt").unwrap(),
            Endpoint::Local { .. }
        ));
        assert!(matches!(
            parse_endpoint("/tmp/a:b").unwrap(),
            Endpoint::Local { .. }
        ));
    }

    #[test]
    fn parses_remote_device_user_and_ipv6() {
        assert_eq!(
            parse_endpoint("gpu-box:/tmp/out.bin").unwrap(),
            Endpoint::Remote(RemoteEndpoint {
                user: None,
                device: "gpu-box".into(),
                path: "/tmp/out.bin".into(),
                raw_path: "/tmp/out.bin".into(),
            })
        );
        assert_eq!(
            parse_endpoint("alice@gpu-box:~/logs/app.log").unwrap(),
            Endpoint::Remote(RemoteEndpoint {
                user: Some("alice".into()),
                device: "gpu-box".into(),
                path: "logs/app.log".into(),
                raw_path: "~/logs/app.log".into(),
            })
        );
        assert_eq!(
            parse_endpoint("[fd7a:115c::1]:/data/").unwrap(),
            Endpoint::Remote(RemoteEndpoint {
                user: None,
                device: "fd7a:115c::1".into(),
                path: "/data/".into(),
                raw_path: "/data/".into(),
            })
        );
        assert_eq!(
            parse_endpoint("ops@[fd7a:115c::42]:~").unwrap(),
            Endpoint::Remote(RemoteEndpoint {
                user: Some("ops".into()),
                device: "fd7a:115c::42".into(),
                path: String::new(),
                raw_path: "~".into(),
            })
        );
        assert!(parse_endpoint("@gpu-box:/tmp").is_err());
        assert!(parse_endpoint("[]:/tmp").is_err());
    }

    #[test]
    fn parses_qualified_and_email_qualified_remote_endpoints() {
        assert_eq!(
            parse_endpoint("chentaocao/cs9242a:/tmp/a.bin").unwrap(),
            Endpoint::Remote(RemoteEndpoint {
                user: None,
                device: "chentaocao/cs9242a".into(),
                path: "/tmp/a.bin".into(),
                raw_path: "/tmp/a.bin".into(),
            })
        );
        assert_eq!(
            parse_endpoint("alice@example.org/cs9242a:/tmp/a.bin").unwrap(),
            Endpoint::Remote(RemoteEndpoint {
                user: None,
                device: "alice@example.org/cs9242a".into(),
                path: "/tmp/a.bin".into(),
                raw_path: "/tmp/a.bin".into(),
            })
        );
        assert_eq!(
            parse_endpoint("root@chentaocao/cs9242a:~/f.txt").unwrap(),
            Endpoint::Remote(RemoteEndpoint {
                user: Some("root".into()),
                device: "chentaocao/cs9242a".into(),
                path: "f.txt".into(),
                raw_path: "~/f.txt".into(),
            })
        );
        assert_eq!(
            parse_endpoint("6b2124830000000000000001/6b2127850c89c89734166727:/etc/hosts").unwrap(),
            Endpoint::Remote(RemoteEndpoint {
                user: None,
                device: "6b2124830000000000000001/6b2127850c89c89734166727".into(),
                path: "/etc/hosts".into(),
                raw_path: "/etc/hosts".into(),
            })
        );
        assert!(matches!(
            parse_endpoint("./owner/dev:file").unwrap(),
            Endpoint::Local { .. }
        ));
        assert!(matches!(
            parse_endpoint("a/b/c:file").unwrap(),
            Endpoint::Local { .. }
        ));
        assert!(matches!(
            parse_endpoint("alice/bob@devbox:/tmp/x").unwrap(),
            Endpoint::Local { .. }
        ));
    }

    #[test]
    fn splits_glob_prefixes_cleanly() {
        assert_eq!(
            split_glob_prefix("/var/log/*.log"),
            ("/var/log".into(), "*.log".into())
        );
        assert_eq!(
            split_glob_prefix("runs/**/ckpt-*.bin"),
            ("runs".into(), "**/ckpt-*.bin".into())
        );
        assert_eq!(split_glob_prefix("*.txt"), ("".into(), "*.txt".into()));
    }
}
