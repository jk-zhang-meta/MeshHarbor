// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Explicit update-channel boundaries, independent of release selection/signatures.
//!
//! By default both manifest and artifacts stay under the enrolled center prefix.
//! UPDATE_URL selects one manifest endpoint, never a fallback chain.
//! UPDATE_ASSET_BASE_URL explicitly delegates artifact hosting to one HTTPS
//! origin + path prefix; it does not delegate the manifest or signing identity.
use reqwest::Url;

pub const DEFAULT_CENTER_URL: &str = "https://www.itachi.fans/meshharbor";

#[derive(Debug, Clone)]
pub struct UpdateOrigin {
    feed: Url,
    feed_base: Url,
    asset_base: Url,
}

fn checked_url(raw: &str) -> Result<Url, String> {
    // Reject ambiguous paths BEFORE URL parsing can normalize dot segments.
    let path = raw.split('?').next().unwrap_or(raw);
    if path.contains('\\') || raw.chars().any(|c| c.is_control()) {
        return Err("update URL contains an ambiguous path".into());
    }
    let lower = path.to_ascii_lowercase();
    for escape in ["%2e", "%2f", "%5c", "%25", "%00", "%0a", "%0d"] {
        if lower.contains(escape) {
            return Err("update URL contains an encoded path separator/traversal".into());
        }
    }
    let raw_path = path.split_once("://").and_then(|(_, s)| s.split_once('/'));
    if raw_path.is_some_and(|(_, p)| p.split('/').any(|s| s == "." || s == "..")) {
        return Err("update URL contains a dot segment".into());
    }
    let url = Url::parse(raw).map_err(|_| "invalid update URL")?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || url.host_str().is_some_and(|h| h.contains('*'))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err("updates require an HTTPS URL without userinfo or fragment".into());
    }
    Ok(url)
}

fn base(raw: &str) -> Result<Url, String> {
    let mut url = checked_url(raw)?;
    if url.query().is_some() {
        return Err("update base must not contain a query".into());
    }
    let path = format!("{}/", url.path().trim_end_matches('/'));
    url.set_path(&path);
    Ok(url)
}

fn within(url: &Url, boundary: &Url) -> bool {
    url.origin() == boundary.origin() && url.path().starts_with(boundary.path())
}

fn is_itachi_fans_center_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower.strip_suffix(".itachi.fans").is_some_and(|prefix| {
        !prefix.is_empty()
            && !prefix.starts_with('.')
            && !prefix.ends_with('.')
            && prefix != "dl"
            && !prefix.ends_with(".dl")
    })
}

fn valid_edge_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn is_allowed_itachi_edge_asset_url(url: &Url) -> bool {
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.port_or_known_default(), Some(443 | 2087))
    {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let lower_host = host.to_ascii_lowercase();
    let Some(label) = lower_host.strip_suffix(".dl.itachi.fans") else {
        return false;
    };
    if !valid_edge_dns_label(label) {
        return false;
    }
    let Some(rest) = url.path().strip_prefix("/d/") else {
        return false;
    };
    let mut segs = rest.split('/');
    let (Some(token), Some(filename), None) = (segs.next(), segs.next(), segs.next()) else {
        return false;
    };
    !token.is_empty()
        && token != "."
        && token != ".."
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !filename.is_empty()
        && filename != "."
        && filename != ".."
}

impl UpdateOrigin {
    pub fn resolve(
        center: &str,
        explicit_feed: Option<&str>,
        explicit_asset_base: Option<&str>,
    ) -> Result<Self, String> {
        let center = base(center)?;
        let feed = match explicit_feed {
            Some(raw) => checked_url(raw)?,
            None => center
                .join("api/agent/latest-release")
                .map_err(|_| "invalid center prefix")?,
        };
        let mut feed_base = feed.clone();
        feed_base.set_query(None);
        let path = feed.path().rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        feed_base.set_path(&format!("{path}/"));
        let asset_base = match explicit_asset_base {
            Some(raw) => base(raw)?,
            None => center,
        };
        Ok(Self {
            feed,
            feed_base,
            asset_base,
        })
    }

    pub fn feed(&self) -> &Url {
        &self.feed
    }

    pub fn asset_url(&self, raw: &str) -> Result<Url, String> {
        let url = checked_url(raw)?;
        if !within(&url, &self.asset_base) {
            return Err("asset URL is outside the explicit update artifact boundary".into());
        }
        Ok(url)
    }

    pub fn is_same_asset_origin(&self, url: &Url) -> bool {
        within(url, &self.asset_base)
    }

    pub fn permits_same_origin_asset_redirect(&self, raw: &str, previous: usize) -> bool {
        if previous >= 3 {
            return false;
        }
        checked_url(raw).is_ok_and(|url| within(&url, &self.asset_base))
    }

    fn allows_itachi_edge_redirect(&self) -> bool {
        self.asset_base
            .host_str()
            .is_some_and(is_itachi_fans_center_host)
    }

    pub fn permits_redirect(&self, raw: &str, asset: bool, previous: usize) -> bool {
        if previous >= 3 {
            return false;
        }
        checked_url(raw).is_ok_and(|url| {
            if asset {
                within(&url, &self.asset_base)
                    || (self.allows_itachi_edge_redirect() && is_allowed_itachi_edge_asset_url(&url))
            } else {
                within(&url, &self.feed_base)
            }
        })
    }
}

pub fn validate_asset_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', ':'])
        || name.chars().any(|c| c.is_control())
    {
        return Err("update asset name must be a plain filename".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn own_default_retains_prefix_and_rejects_upstream_proxy_payload() {
        let p = UpdateOrigin::resolve(DEFAULT_CENTER_URL, None, None).unwrap();
        assert_eq!(
            p.feed().as_str(),
            "https://www.itachi.fans/meshharbor/api/agent/latest-release"
        );
        assert!(
            p.asset_url("https://www.itachi.fans/meshharbor/downloads/agent.deb")
                .is_ok()
        );
        for url in [
            "https://github.com/jk-zhang-meta/MeshHarbor/releases/download/agent-v9/agent.deb",
            "https://meshharbor.itachi.fans/agent.deb",
            "https://www.itachi.fans/meshharbor-evil/a.deb",
            "https://www.itachi.fans/a.deb",
        ] {
            assert!(p.asset_url(url).is_err(), "{url}");
        }
    }
    #[test]
    fn custom_center_and_endpoint_are_independent_explicit_inputs() {
        let p = UpdateOrigin::resolve(
            "https://center.invalid:8443/owned/v2/",
            Some("https://feed.invalid/release/list?channel=stable"),
            None,
        )
        .unwrap();
        assert_eq!(
            p.feed().as_str(),
            "https://feed.invalid/release/list?channel=stable"
        );
        assert!(
            p.asset_url("https://center.invalid:8443/owned/v2/agent.deb")
                .is_ok()
        );
        assert!(
            p.asset_url("https://feed.invalid/release/agent.deb")
                .is_err()
        );
        let p = UpdateOrigin::resolve("https://center.invalid/prefix", None, None).unwrap();
        assert_eq!(
            p.feed().as_str(),
            "https://center.invalid/prefix/api/agent/latest-release"
        );
    }
    #[test]
    fn cross_origin_artifacts_require_one_explicit_prefix() {
        let p = UpdateOrigin::resolve(
            DEFAULT_CENTER_URL,
            None,
            Some("https://owned-cdn.invalid/releases/meshharbor"),
        )
        .unwrap();
        assert!(
            p.asset_url("https://owned-cdn.invalid/releases/meshharbor/a.deb")
                .is_ok()
        );
        assert!(
            p.asset_url("https://owned-cdn.invalid/releases/else/a.deb")
                .is_err()
        );
        assert!(
            p.asset_url("https://www.itachi.fans/meshharbor/a.deb")
                .is_err()
        );
    }
    #[test]
    fn ambiguous_or_unsecured_urls_are_refused_before_effects() {
        let p = UpdateOrigin::resolve(DEFAULT_CENTER_URL, None, None).unwrap();
        for url in [
            "http://www.itachi.fans/meshharbor/a",
            "https://user@www.itachi.fans/meshharbor/a",
            "https://www.itachi.fans/meshharbor/a#fragment",
            "https://www.itachi.fans/meshharbor/../a",
            "https://www.itachi.fans/meshharbor/%2e%2e/a",
            "https://www.itachi.fans/meshharbor/%252e%252e/a",
            "https://www.itachi.fans/meshharbor/a%2fb",
            "https://www.itachi.fans/meshharbor/a\\b",
        ] {
            assert!(p.asset_url(url).is_err(), "{url}");
        }
        assert!(UpdateOrigin::resolve(DEFAULT_CENTER_URL, Some(""), None).is_err());
        assert!(
            UpdateOrigin::resolve(DEFAULT_CENTER_URL, None, Some("https://*.invalid/releases"))
                .is_err()
        );
        assert!(UpdateOrigin::resolve("http://center.invalid/prefix", None, None).is_err());
        assert!(
            UpdateOrigin::resolve(
                DEFAULT_CENTER_URL,
                None,
                Some("https://cdn.invalid/base?x=y")
            )
            .is_err()
        );
    }
    #[test]
    fn redirects_stay_in_their_own_origin_prefix_and_budget() {
        let p = UpdateOrigin::resolve(DEFAULT_CENTER_URL, None, None).unwrap();
        assert!(p.permits_redirect(
            "https://www.itachi.fans/meshharbor/api/agent/list",
            false,
            1
        ));
        assert!(!p.permits_redirect("https://www.itachi.fans/meshharbor/downloads/a", false, 1));
        assert!(!p.permits_redirect(
            "https://www.itachi.fans/meshharbor/api/agent/list",
            false,
            3
        ));
        assert!(p.permits_redirect("https://www.itachi.fans/meshharbor/downloads/a", true, 1));
        assert!(!p.permits_redirect("https://evil.invalid/meshharbor/downloads/a", true, 1));
        assert!(!p.permits_redirect("https://www.itachi.fans/other/a", true, 1));
    }
    #[test]
    fn itachi_edge_redirects_are_allowed_only_for_assets_on_itachi_centers() {
        let p = UpdateOrigin::resolve(DEFAULT_CENTER_URL, None, None).unwrap();
        // Valid edge asset redirects on :443 (default or explicit) and :2087.
        for ok in [
            "https://hkg.dl.itachi.fans/d/v1.payload.sig/meshharbor_9.6.0_amd64.deb",
            "https://can.dl.itachi.fans:2087/d/v1.payload.sig/meshharbor_9.6.0_amd64.deb",
            "https://hnd.dl.itachi.fans:443/d/v1.payload.sig/meshharbor_9.6.0_amd64.deb",
        ] {
            assert!(p.permits_redirect(ok, true, 1), "asset redirect should allow {ok}");
            assert!(!p.permits_redirect(ok, false, 1), "manifest redirect must reject {ok}");
            assert!(
                !p.permits_same_origin_asset_redirect(ok, 1),
                "same-origin sidecar redirect must reject {ok}"
            );
        }
        // Invalid edge URLs: wrong port, multi-label host, bare suffix, query, fragment,
        // userinfo, traversal, non-/d/ path, http, evil host.
        for bad in [
            "http://hkg.dl.itachi.fans/d/v1.payload.sig/a.deb",
            "https://dl.itachi.fans/d/v1.payload.sig/a.deb",
            "https://a.b.dl.itachi.fans/d/v1.payload.sig/a.deb",
            "https://-hkg.dl.itachi.fans/d/v1.payload.sig/a.deb",
            "https://hkg.dl.itachi.fans:8443/d/v1.payload.sig/a.deb",
            "https://hkg.dl.itachi.fans:2083/d/v1.payload.sig/a.deb",
            "https://user@hkg.dl.itachi.fans/d/v1.payload.sig/a.deb",
            "https://hkg.dl.itachi.fans/d/v1.payload.sig/a.deb?x=1",
            "https://hkg.dl.itachi.fans/d/v1.payload.sig/a.deb#frag",
            "https://hkg.dl.itachi.fans/d/v1.payload.sig/../a.deb",
            "https://hkg.dl.itachi.fans/d/v1.payload.sig/a%2fb.deb",
            "https://hkg.dl.itachi.fans/other/v1.payload.sig/a.deb",
            "https://hkg.dl.itachi.fans/d/v1.payload.sig/",
            "https://hkg.dl.itachi.fans.evil.invalid/d/v1.payload.sig/a.deb",
        ] {
            assert!(!p.permits_redirect(bad, true, 1), "must reject {bad}");
        }
        // Custom self-hosted centers and custom asset bases remain strictly same-origin.
        let custom = UpdateOrigin::resolve("https://center.invalid/meshharbor", None, None).unwrap();
        assert!(!custom.permits_redirect(
            "https://hkg.dl.itachi.fans/d/v1.payload.sig/a.deb",
            true,
            1
        ));
        let custom_cdn = UpdateOrigin::resolve(
            DEFAULT_CENTER_URL,
            None,
            Some("https://owned-cdn.invalid/releases"),
        )
        .unwrap();
        assert!(!custom_cdn.permits_redirect(
            "https://hkg.dl.itachi.fans/d/v1.payload.sig/a.deb",
            true,
            1
        ));
    }
    #[test]
    fn staging_names_cannot_escape_or_use_windows_drive_syntax() {
        for name in [
            "", ".", "..", "../a.deb", "a/b", "a\\b", "C:a.deb", "a\n.deb",
        ] {
            assert!(validate_asset_name(name).is_err());
        }
        assert!(validate_asset_name("meshharbor-agent_0.4.151_amd64.deb").is_ok());
    }
}
