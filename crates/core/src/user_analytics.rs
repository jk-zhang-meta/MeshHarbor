// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Platform user analytics (wave 2): who is connected, for how long,
//! from what browser, and from where.
//!
//! **Privacy shape, decided up front.** The raw client IP is used ONCE,
//! at connect time, to resolve a country — and then dropped. Nothing
//! here stores an address, and page paths are normalised (`/tenant/:id`)
//! so no room, message or tenant identifier ends up in an analytics
//! row. What remains is deliberately coarse: user, org, duration,
//! browser family, platform, country, page.
//!
//! Country resolution is OPTIONAL and pluggable — point
//! `MESHHARBOR__STATS__GEOIP_MMDB` at a MaxMind-format country database
//! (DB-IP, GeoLite2) and it resolves; leave it unset, or set it empty, and
//! every session records `unknown`. The server image names DB-IP's
//! CC BY 4.0 "IP to Country Lite" by default (#1896, `files/geoip/README.md`);
//! no dataset is vendored into the repo, and an absent database yields an
//! honest "we don't know" rather than a guess.

use std::net::IpAddr;

use meshharbor_db::sqlx;
use meshharbor_id::{DateTimeExt, ObjectId, now_ms_truncated, try_from_millis};

/// Browser family + OS platform, the only two things we take from a
/// User-Agent. Hand-rolled: pulling a UA-parsing crate (and its
/// regex database) for two coarse labels is not a trade worth making,
/// and the match order below is the whole subtlety — every Chromium
/// browser also says "Chrome", and everything says "Mozilla".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UaInfo {
    pub browser: &'static str,
    pub platform: &'static str,
}

pub fn parse_ua(ua: &str) -> UaInfo {
    let u = ua.to_ascii_lowercase();
    // Order matters: the more specific brand must win over the engine
    // it embeds (Edge/Opera/Brave all carry "chrome").
    let browser = if u.contains("edg/") || u.contains("edga/") || u.contains("edgios/") {
        "Edge"
    } else if u.contains("opr/") || u.contains("opera") {
        "Opera"
    } else if u.contains("brave") {
        "Brave"
    } else if u.contains("vivaldi") {
        "Vivaldi"
    } else if u.contains("firefox") || u.contains("fxios") {
        "Firefox"
    } else if u.contains("chrome") || u.contains("crios") || u.contains("chromium") {
        "Chrome"
    } else if u.contains("safari") {
        // Only after every Chromium brand is excluded: they all claim
        // "safari" for legacy reasons.
        "Safari"
    } else if u.contains("electron") || u.contains("tauri") || u.contains("meshharbor") {
        "Desktop app"
    } else if u.is_empty() {
        "unknown"
    } else {
        "Other"
    };

    let platform = if u.contains("android") {
        "Android"
    } else if u.contains("iphone") || u.contains("ipad") || u.contains("ios") {
        "iOS"
    } else if u.contains("windows") {
        "Windows"
    } else if u.contains("mac os") || u.contains("macintosh") {
        "macOS"
    } else if u.contains("cros") {
        "ChromeOS"
    } else if u.contains("linux") || u.contains("x11") {
        "Linux"
    } else {
        "unknown"
    };

    UaInfo { browser, platform }
}

/// Country lookup backed by an optional MaxMind-format database.
///
/// Held as `Option`: with no database configured every call answers
/// `None`, which surfaces as `unknown` — never a fabricated country.
pub struct GeoIp {
    reader: Option<maxminddb::Reader<Vec<u8>>>,
    dataset_epoch: std::sync::atomic::AtomicU64,
}

/// The loaded reader's own version metadata, not an IP label or a guessed
/// filename. This is NOT a content hash or a cryptographic attestation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GeoIpDatasetIdentity {
    pub database_type: String,
    pub build_epoch: u64,
    pub ip_version: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoIpSecurityLookup {
    pub dataset: Option<GeoIpDatasetIdentity>,
    pub country_code: Option<String>,
}

pub use meshharbor_remote_control::models::GeoLevel;

/// Physical location resolved from a MaxMind/DB-IP City or Country MMDB.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct GeoIpLocation {
    pub country_code: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lon: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accuracy_radius_km: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo_level: Option<GeoLevel>,
}

impl GeoIpLocation {
    /// Return the resolved `geo_level`, falling back to [`GeoLevel::Country`]
    /// when a caller resolved a country code outside `lookup_location` (e.g.
    /// persisted `country_code` or static-endpoint zone country) while MMDB
    /// city/region lookup yielded nothing.
    pub fn effective_geo_level(&self, effective_country_code: Option<&str>) -> Option<GeoLevel> {
        self.geo_level.or_else(|| {
            effective_country_code
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .map(|_| GeoLevel::Country)
        })
    }
}

/// Warn during the last 30 days of the 120-day security validity window.
const GEOIP_WARN_BEFORE_EXPIRY_SECS: u64 = 30 * 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GeoIpFreshness {
    Missing,
    Invalid,
    Current,
    Expiring { remaining_secs: u64 },
    Expired,
}

// Keep the boundary identical to business_authority::dataset_current:
// exactly MAX age is valid, the following second is expired.
fn geoip_freshness(metadata: Option<(&str, u64)>, now_secs: u64) -> GeoIpFreshness {
    let Some((database_type, build_epoch)) = metadata else {
        return GeoIpFreshness::Missing;
    };
    if database_type.is_empty() || build_epoch == 0 || build_epoch > now_secs {
        return GeoIpFreshness::Invalid;
    }
    let age = now_secs - build_epoch;
    let max = crate::business_authority::MAX_GEOIP_DATASET_AGE_SECS;
    if age > max {
        GeoIpFreshness::Expired
    } else if age >= max - GEOIP_WARN_BEFORE_EXPIRY_SECS {
        GeoIpFreshness::Expiring {
            remaining_secs: max - age,
        }
    } else {
        GeoIpFreshness::Current
    }
}

impl GeoIp {
    /// Open the database named by `stats.geoip_mmdb`. A missing or
    /// unreadable file is logged and degrades to "no geo", because
    /// analytics must never keep the server from starting.
    ///
    /// An EMPTY value is an explicit "off", not a broken path. The image
    /// names a database by default (#1896), so an operator who wants no
    /// country lookup at all sets the variable to `""`. That must not log a
    /// warning on every boot.
    pub fn open(path: Option<&str>) -> Self {
        let path = path.map(str::trim).filter(|p| !p.is_empty());
        let reader = path.and_then(|p| match maxminddb::Reader::open_readfile(p) {
            Ok(r) => {
                // WHICH database and HOW OLD: a country database goes stale
                // month by month, and the dashboard's credit depends on whose
                // data it is. The image's CI smoke greps this line.
                tracing::info!(
                    path = %p,
                    database = %r.metadata.database_type,
                    built = %built_on(r.metadata.build_epoch),
                    "geoip database loaded"
                );
                Some(r)
            }
            Err(e) => {
                tracing::warn!(path = %p, %e, "geoip database unusable — countries will read 'unknown'");
                None
            }
        });
        Self {
            reader,
            dataset_epoch: std::sync::atomic::AtomicU64::new(1),
        }
    }

    /// Monotonic generation bumped when the GeoIP dataset freshness is
    /// re-evaluated or reloaded so cached tunnel/forward zone verdicts
    /// re-verify against current dataset validity.
    pub fn dataset_generation(&self) -> u64 {
        self.dataset_epoch
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn bump_dataset_generation(&self) {
        self.dataset_epoch
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    /// Report the loaded reader's security freshness without inspecting or
    /// logging any address. This does not reload the reader or grant access.
    pub fn warn_if_dataset_stale(&self) {
        self.bump_dataset_generation();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs());
        let metadata = self
            .reader
            .as_ref()
            .map(|r| (r.metadata.database_type.as_str(), r.metadata.build_epoch));
        match geoip_freshness(metadata, now) {
            GeoIpFreshness::Missing => tracing::warn!(
                "geoip security dataset missing; geographic zone evidence unavailable"
            ),
            GeoIpFreshness::Invalid => tracing::warn!(
                "geoip security dataset metadata or system clock invalid; geographic zone evidence unavailable"
            ),
            GeoIpFreshness::Expiring { remaining_secs } => tracing::warn!(
                remaining_secs,
                "geoip security dataset approaching expiry; refresh and restart the service"
            ),
            GeoIpFreshness::Expired => tracing::warn!(
                "geoip security dataset expired; geographic zone evidence unavailable until refreshed and restarted"
            ),
            GeoIpFreshness::Current => {}
        }
    }

    pub fn enabled(&self) -> bool {
        self.reader.is_some()
    }

    /// The loaded database's own `database_type` (`DBIP-Country-Lite`,
    /// `GeoLite2-Country`, …), or `None` with no database. The dashboard
    /// keys its attribution on this, so a deployment that supplies its own
    /// database is never credited to someone else's.
    pub fn database(&self) -> Option<&str> {
        self.reader
            .as_ref()
            .map(|r| r.metadata.database_type.as_str())
    }

    /// ISO country code for an address, or `None` when unresolvable —
    /// an address the database doesn't cover is a normal outcome, not an
    /// error worth logging on every connection.
    pub fn country(&self, ip: IpAddr) -> Option<String> {
        let ip = normalize_ip(ip);
        let r = self.reader.as_ref()?;
        if let Ok(looked) = r.lookup::<maxminddb::geoip2::Country>(ip) {
            return looked.country.and_then(|c| c.iso_code).map(str::to_string);
        }
        let looked: maxminddb::geoip2::City = r.lookup(ip).ok()?;
        looked.country.and_then(|c| c.iso_code).map(str::to_string)
    }

    /// Physical location (`country_code`, `country`, `region`, `city`, `lat`,
    /// `lon`, `accuracy_radius_km`, `geo_level`) from a City MMDB, falling back
    /// to `geoip2::Country` on Country-only MMDBs.
    /// Prefers `"zh-CN"` names when present, falling back to `"en"`.
    ///
    /// Coordinates and `accuracy_radius_km` are emitted with `geo_level = Coords`
    /// only when the MMDB record resolves a city AND supplies valid finite WGS-84
    /// coordinates. Country- and subdivision-only MMDB records that include a
    /// coarse centroid remain `Region` or `Country` with `None` coordinates so
    /// callers never mistake an admin centroid for city-level coordinates.
    pub fn lookup_location(&self, ip: IpAddr) -> GeoIpLocation {
        let Some(ip) = canonical_public_ip(ip) else {
            return GeoIpLocation::default();
        };
        let Some(r) = self.reader.as_ref() else {
            return GeoIpLocation::default();
        };
        if let Ok(city) = r.lookup::<maxminddb::geoip2::City>(ip) {
            let country_code = city
                .country
                .as_ref()
                .and_then(|c| c.iso_code)
                .filter(|code| crate::business_authority::known_zone(Some(code)).is_some())
                .map(str::to_string);
            let country = city
                .country
                .as_ref()
                .and_then(|c| pick_localized_name(c.names.as_ref()));
            let region = city
                .subdivisions
                .as_ref()
                .and_then(|subs| subs.first())
                .and_then(|sub| pick_localized_name(sub.names.as_ref()));
            let city_name = city
                .city
                .as_ref()
                .and_then(|c| pick_localized_name(c.names.as_ref()));
            let raw_coords = city
                .location
                .as_ref()
                .and_then(|loc| valid_wgs84_coords(loc.latitude, loc.longitude));
            let raw_accuracy_radius_km = raw_coords.and_then(|_| {
                city.location
                    .as_ref()
                    .and_then(|loc| loc.accuracy_radius)
                    .filter(|&r| r > 0)
            });

            let (lat, lon, accuracy_radius_km, geo_level) = match (&city_name, raw_coords) {
                (Some(_), Some((lat, lon))) => (
                    Some(lat),
                    Some(lon),
                    raw_accuracy_radius_km,
                    Some(GeoLevel::Coords),
                ),
                (Some(_), None) => (None, None, None, Some(GeoLevel::City)),
                (None, _) if region.is_some() => (None, None, None, Some(GeoLevel::Region)),
                (None, _) if country_code.is_some() || country.is_some() => {
                    (None, None, None, Some(GeoLevel::Country))
                }
                (None, _) => (None, None, None, None),
            };

            return GeoIpLocation {
                country_code,
                country,
                region,
                city: city_name,
                lat,
                lon,
                accuracy_radius_km,
                geo_level,
            };
        }
        if let Ok(country_rec) = r.lookup::<maxminddb::geoip2::Country>(ip) {
            let country_code = country_rec
                .country
                .as_ref()
                .and_then(|c| c.iso_code)
                .filter(|code| crate::business_authority::known_zone(Some(code)).is_some())
                .map(str::to_string);
            let country = country_rec
                .country
                .as_ref()
                .and_then(|c| pick_localized_name(c.names.as_ref()));
            let geo_level =
                (country_code.is_some() || country.is_some()).then_some(GeoLevel::Country);
            return GeoIpLocation {
                country_code,
                country,
                region: None,
                city: None,
                lat: None,
                lon: None,
                accuracy_radius_km: None,
                geo_level,
            };
        }
        GeoIpLocation::default()
    }

    /// Classify a public IP into [`crate::business_authority::BusinessZone`]
    /// (`"CN"` => `Mainland`, any other known ISO country including `"HK"`,
    /// `"MO"`, `"TW"` => `NonMainland`). Works with both City and Country MMDBs.
    pub fn zone_of_ip(&self, ip: IpAddr) -> Option<crate::business_authority::BusinessZone> {
        let lookup = self.security_lookup(ip);
        crate::business_authority::known_zone(lookup.country_code.as_deref())
    }

    /// Security producers use the same loaded reader regardless of whether
    /// optional analytics collection is enabled. Missing data stays unknown.
    pub fn security_lookup(&self, ip: IpAddr) -> GeoIpSecurityLookup {
        let ip = normalize_ip(ip);
        let dataset = self.reader.as_ref().map(|r| GeoIpDatasetIdentity {
            database_type: r.metadata.database_type.clone(),
            build_epoch: r.metadata.build_epoch,
            ip_version: r.metadata.ip_version,
        });
        GeoIpSecurityLookup {
            // A loopback/private proxy is not a geographically located client.
            // Do not let an unusually broad database turn a missing trusted
            // proxy configuration into a fabricated non-mainland observation.
            country_code: if private_or_local_source(ip) {
                None
            } else {
                self.country(ip)
            },
            dataset,
        }
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v)),
        ip => ip,
    }
}

/// Normalize IPv4-mapped IPv6 and filter out loopback/private/link-local/CGNAT
/// addresses, returning `Some(ip)` only for public routable addresses.
pub fn canonical_public_ip(ip: IpAddr) -> Option<IpAddr> {
    let ip = normalize_ip(ip);
    (!private_or_local_source(ip)).then_some(ip)
}

fn pick_localized_name(names: Option<&std::collections::BTreeMap<&str, &str>>) -> Option<String> {
    let names = names?;
    for lang in ["zh-CN", "en"] {
        if let Some(val) = names.get(lang).map(|s| s.trim()).filter(|s| !s.is_empty()) {
            return Some(val.to_string());
        }
    }
    None
}

/// Validate a WGS-84 coordinate pair from an MMDB `location` record.
///
/// Rejects missing half-pairs, `NaN`/infinite values, out-of-range coordinates,
/// and exact `(0.0, 0.0)` ("Null Island" in the Gulf of Guinea, a common
/// missing-coordinate sentinel in GeoIP datasets). Normalizes `-0.0` to `0.0`.
fn valid_wgs84_coords(lat: Option<f64>, lon: Option<f64>) -> Option<(f64, f64)> {
    let (lat, lon) = (lat?, lon?);
    if !lat.is_finite() || !lon.is_finite() {
        return None;
    }
    if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
        return None;
    }
    let lat = if lat == 0.0 { 0.0 } else { lat };
    let lon = if lon == 0.0 { 0.0 } else { lon };
    if lat == 0.0 && lon == 0.0 {
        return None;
    }
    Some((lat, lon))
}

/// Only explicit private/local source categories are excluded here. This is not
/// a hand-maintained "all global Internet addresses" classifier: other special
/// addresses still require an actual country result from the loaded database.
fn private_or_local_source(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let a = v.octets();
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_multicast()
                || v.is_broadcast()
                || a[0] == 0
                || a[0] >= 240
                || (a[0] == 100 && (64..128).contains(&a[1]))
        }
        IpAddr::V6(v) => {
            let first = v.segments()[0];
            v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || first & 0xfe00 == 0xfc00
                || first & 0xffc0 == 0xfe80
        }
    }
}

/// The database's `build_epoch` as a calendar date, for the load log.
fn built_on(epoch: u64) -> String {
    let date = i64::try_from(epoch)
        .ok()
        .and_then(|s| s.checked_mul(1000))
        .and_then(try_from_millis)
        .map(|dt| dt.to_rfc3339_utc());
    match date {
        Some(d) => d.get(..10).unwrap_or(&d).to_string(),
        None => format!("epoch {epoch}"),
    }
}

/// Collapse a SPA path to its route shape: every id-looking segment
/// becomes `:id`, so analytics rows can be grouped by page without
/// carrying tenant/room/message identifiers around.
pub fn normalize_path(path: &str) -> String {
    let cleaned = path.split(['?', '#']).next().unwrap_or(path);
    let mut out = String::with_capacity(cleaned.len());
    for seg in cleaned.split('/') {
        if seg.is_empty() {
            continue;
        }
        out.push('/');
        if is_id_like(seg) {
            out.push_str(":id");
        } else {
            out.push_str(&seg.to_ascii_lowercase());
        }
    }
    if out.is_empty() { "/".to_string() } else { out }
}

fn is_id_like(seg: &str) -> bool {
    // 24-hex ObjectId, a UUID, or any long digit run.
    let hex24 = seg.len() == 24 && seg.chars().all(|c| c.is_ascii_hexdigit());
    let uuid = seg.len() == 36 && seg.matches('-').count() == 4;
    let numeric = seg.len() > 6 && seg.chars().all(|c| c.is_ascii_digit());
    hex24 || uuid || numeric
}

/// Open a WS session row and return its id (for the close update).
#[allow(clippy::too_many_arguments)]
pub async fn open_session(
    state: &crate::Core,
    user_id: ObjectId,
    tenant_id: Option<ObjectId>,
    ua: &str,
    ip: Option<IpAddr>,
) -> Option<ObjectId> {
    if !state.settings.stats.enabled {
        return None;
    }
    let info = parse_ua(ua);
    // The IP is resolved and DROPPED here — it is never written.
    let country = ip
        .and_then(|ip| state.geoip.country(ip))
        .unwrap_or_else(|| "unknown".to_string());
    let id = ObjectId::new();
    let now = now_ms_truncated();
    let sql = format!(
        "INSERT INTO {WS_SESSIONS} \
         (id, user_id, tenant_id, started_at, ended_at, browser, platform, country, pod) \
         VALUES ($1, $2, $3, $4, NULL, $5, $6, $7, $8)"
    );
    match sqlx::query(&sql)
        .bind(id)
        .bind(user_id)
        .bind(tenant_id)
        .bind(now)
        .bind(info.browser)
        .bind(info.platform)
        .bind(&country)
        .bind(&state.pod.pod_id)
        .execute(state.db.pool())
        .await
    {
        Ok(_) => Some(id),
        Err(e) => {
            tracing::debug!(%e, "ws session open persist failed");
            None
        }
    }
}

/// Close a WS session row, stamping its duration.
pub async fn close_session(state: &crate::Core, id: ObjectId) {
    let now = now_ms_truncated();
    let sql = format!(
        "UPDATE {WS_SESSIONS} \
         SET ended_at = $2, \
             duration_s = EXTRACT(EPOCH FROM ($2 - started_at))::double precision \
         WHERE id = $1 AND ended_at IS NULL"
    );
    if let Err(e) = sqlx::query(&sql)
        .bind(id)
        .bind(now)
        .execute(state.db.pool())
        .await
    {
        tracing::debug!(%e, "ws session close persist failed");
    }
}

pub const WS_SESSIONS: &str = "ws_sessions";
pub const PAGE_VIEWS: &str = "page_views";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geoip_freshness_matches_security_expiry_boundary() {
        let max = crate::business_authority::MAX_GEOIP_DATASET_AGE_SECS;
        let built = 1_700_000_000;
        let meta = Some(("DBIP-Country-Lite", built));
        assert_eq!(geoip_freshness(None, built), GeoIpFreshness::Missing);
        assert_eq!(
            geoip_freshness(Some(("", built)), built),
            GeoIpFreshness::Invalid
        );
        assert_eq!(
            geoip_freshness(Some(("db", 0)), built),
            GeoIpFreshness::Invalid
        );
        assert_eq!(geoip_freshness(meta, built - 1), GeoIpFreshness::Invalid);
        assert_eq!(
            geoip_freshness(meta, built + max - GEOIP_WARN_BEFORE_EXPIRY_SECS - 1),
            GeoIpFreshness::Current
        );
        assert_eq!(
            geoip_freshness(meta, built + max - GEOIP_WARN_BEFORE_EXPIRY_SECS),
            GeoIpFreshness::Expiring {
                remaining_secs: GEOIP_WARN_BEFORE_EXPIRY_SECS
            }
        );
        assert_eq!(
            geoip_freshness(meta, built + max),
            GeoIpFreshness::Expiring { remaining_secs: 0 }
        );
        assert_eq!(
            geoip_freshness(meta, built + max + 1),
            GeoIpFreshness::Expired
        );
    }

    #[test]
    fn ua_brand_beats_the_engine_it_embeds() {
        // Every Chromium browser also says "Chrome", and all of them say
        // "Safari" — the specific brand has to win.
        let edge = parse_ua(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
             Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0",
        );
        assert_eq!(edge.browser, "Edge");
        assert_eq!(edge.platform, "Windows");

        let chrome = parse_ua(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) \
             Chrome/126.0.0.0 Safari/537.36",
        );
        assert_eq!(chrome.browser, "Chrome");
        assert_eq!(chrome.platform, "Linux");

        let safari = parse_ua(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 \
             (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
        );
        assert_eq!(safari.browser, "Safari");
        assert_eq!(safari.platform, "macOS");

        let ff = parse_ua("Mozilla/5.0 (Windows NT 10.0; rv:127.0) Gecko/20100101 Firefox/127.0");
        assert_eq!(ff.browser, "Firefox");

        let ios = parse_ua(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 \
             (KHTML, like Gecko) CriOS/126.0 Mobile/15E148 Safari/604.1",
        );
        assert_eq!(ios.browser, "Chrome");
        assert_eq!(ios.platform, "iOS");
    }

    #[test]
    fn unknown_ua_is_labelled_not_guessed() {
        assert_eq!(parse_ua("").browser, "unknown");
        assert_eq!(parse_ua("").platform, "unknown");
        assert_eq!(parse_ua("curl/8.4.0").browser, "Other");
    }

    #[test]
    fn paths_lose_every_identifier() {
        assert_eq!(
            normalize_path("/tenant/69a1dbbad2000f26adc875ce/room/69a1dbc8d2000f26adc875d5"),
            "/tenant/:id/room/:id"
        );
        assert_eq!(
            normalize_path("/tenant/69a1dbbad2000f26adc875ce"),
            "/tenant/:id"
        );
        assert_eq!(normalize_path("/observability"), "/observability");
        assert_eq!(normalize_path("/"), "/");
        // Query strings and fragments carry ids too — dropped whole.
        assert_eq!(normalize_path("/rooms?tab=all#x"), "/rooms");
        // UUIDs and long digit runs are ids as well.
        assert_eq!(
            normalize_path("/x/123e4567-e89b-12d3-a456-426614174000"),
            "/x/:id"
        );
        assert_eq!(normalize_path("/invite/1234567890"), "/invite/:id");
        // Short numerics are NOT ids — they're usually route params like
        // a page number, and collapsing them would erase real routes.
        assert_eq!(normalize_path("/page/42"), "/page/42");
    }

    #[test]
    fn geoip_without_a_database_answers_unknown_not_a_guess() {
        let g = GeoIp::open(None);
        assert!(!g.enabled());
        assert_eq!(g.country("8.8.8.8".parse().unwrap()), None);
        // No database ⇒ nobody to credit on the dashboard.
        assert_eq!(g.database(), None);
        assert_eq!(
            g.security_lookup("8.8.8.8".parse().unwrap()),
            GeoIpSecurityLookup {
                dataset: None,
                country_code: None
            }
        );
        // A configured-but-missing file degrades the same way.
        let g = GeoIp::open(Some("/nonexistent/GeoLite2-Country.mmdb"));
        assert!(!g.enabled());
        // An empty value is how an operator turns off the image's default
        // database (#1896): off, not a path to try.
        for off in ["", "   "] {
            let g = GeoIp::open(Some(off));
            assert!(!g.enabled());
            assert_eq!(g.database(), None);
        }
    }

    /// A two-record MaxMind DB (format 2.0), built byte by byte: one IPv4
    /// search-tree node sends 0.0.0.0/1 to `{country: {iso_code: "US"}}` and
    /// 128.0.0.0/1 to `{country: {iso_code: "DE"}}`. Small enough to read in
    /// full, and real enough that the reader the server uses opens it and
    /// decodes the same record shape DB-IP and GeoLite2 ship.
    fn tiny_country_mmdb(database_type: &str) -> Vec<u8> {
        // Data-section encodings (sizes stay < 29, so one control byte).
        fn text(out: &mut Vec<u8>, v: &str) {
            out.push(0x40 | v.len() as u8); // utf8_string
            out.extend_from_slice(v.as_bytes());
        }
        fn map(out: &mut Vec<u8>, entries: u8) {
            out.push(0xE0 | entries);
        }
        fn uint16(out: &mut Vec<u8>, v: u16) {
            out.push(0xA2);
            out.extend_from_slice(&v.to_be_bytes());
        }
        fn uint32(out: &mut Vec<u8>, v: u32) {
            out.push(0xC4);
            out.extend_from_slice(&v.to_be_bytes());
        }
        fn uint64(out: &mut Vec<u8>, v: u64) {
            out.extend_from_slice(&[0x08, 9 - 7]); // extended type 9, 8 bytes
            out.extend_from_slice(&v.to_be_bytes());
        }
        fn country(code: &str) -> Vec<u8> {
            let mut d = Vec::new();
            map(&mut d, 1);
            text(&mut d, "country");
            map(&mut d, 1);
            text(&mut d, "iso_code");
            text(&mut d, code);
            d
        }

        let (us, de) = (country("US"), country("DE"));
        let node_count: u32 = 1;
        // A record above `node_count` points into the data section, at
        // `record - node_count - 16` (the 16 is the zeroed separator).
        let to_us = node_count + 16;
        let to_de = to_us + us.len() as u32;
        let mut db = Vec::new();
        db.extend_from_slice(&to_us.to_be_bytes()[1..]); // 24-bit records
        db.extend_from_slice(&to_de.to_be_bytes()[1..]);
        db.extend_from_slice(&[0; 16]);
        db.extend_from_slice(&us);
        db.extend_from_slice(&de);
        db.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        map(&mut db, 9);
        text(&mut db, "binary_format_major_version");
        uint16(&mut db, 2);
        text(&mut db, "binary_format_minor_version");
        uint16(&mut db, 0);
        text(&mut db, "build_epoch");
        uint64(&mut db, 1_790_812_800); // 2026-10-01T00:00:00Z
        text(&mut db, "database_type");
        text(&mut db, database_type);
        text(&mut db, "description");
        map(&mut db, 1);
        text(&mut db, "en");
        text(&mut db, "test fixture");
        text(&mut db, "ip_version");
        uint16(&mut db, 4);
        text(&mut db, "languages");
        db.extend_from_slice(&[0x01, 11 - 7]); // extended type 11 (array), 1 entry
        text(&mut db, "en");
        text(&mut db, "node_count");
        uint32(&mut db, node_count);
        text(&mut db, "record_size");
        uint16(&mut db, 24);
        db
    }

    #[test]
    fn geoip_resolves_countries_and_names_its_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dbip-country-lite.mmdb");
        std::fs::write(&path, tiny_country_mmdb("DBIP-Country-Lite")).unwrap();

        let g = GeoIp::open(path.to_str());
        assert!(g.enabled(), "a valid database must load");
        // What the dashboard credits: the database's own type, not a guess
        // from the file name.
        assert_eq!(g.database(), Some("DBIP-Country-Lite"));
        let security = g.security_lookup("8.8.8.8".parse().unwrap());
        assert_eq!(security.country_code.as_deref(), Some("US"));
        assert_eq!(
            security.dataset.as_ref().unwrap().database_type,
            "DBIP-Country-Lite"
        );
        assert_eq!(security.dataset.as_ref().unwrap().ip_version, 4);
        assert!(security.dataset.as_ref().unwrap().build_epoch > 0);
        for source in [
            "127.0.0.1",
            "10.1.2.3",
            "100.64.1.1",
            "169.254.1.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            assert_eq!(
                g.security_lookup(source.parse().unwrap()).country_code,
                None,
                "{source}"
            );
        }
        assert_eq!(
            g.security_lookup("::ffff:8.8.8.8".parse().unwrap())
                .country_code
                .as_deref(),
            Some("US")
        );
        // `country.iso_code` is the field the analytics stores. A reader that
        // looked anywhere else (`registered_country`, which DB-IP's Lite
        // database does not carry) would answer `None` for every address,
        // with `geoip: true` on the dashboard.
        assert_eq!(g.country("8.8.8.8".parse().unwrap()).as_deref(), Some("US"));
        assert_eq!(
            g.country("193.0.6.139".parse().unwrap()).as_deref(),
            Some("DE")
        );
    }

    #[test]
    fn geoip_city_and_country_lookup_prefers_zh_cn_and_classifies_zones() {
        use crate::business_authority::BusinessZone::{Mainland, NonMainland};

        fn text(out: &mut Vec<u8>, v: &str) {
            assert!(v.len() < 29);
            out.push(0x40 | v.len() as u8);
            out.extend_from_slice(v.as_bytes());
        }
        fn map(out: &mut Vec<u8>, entries: u8) {
            out.push(0xE0 | entries);
        }
        fn array(out: &mut Vec<u8>, entries: u8) {
            out.extend_from_slice(&[entries, 11 - 7]);
        }
        fn uint16(out: &mut Vec<u8>, v: u16) {
            out.push(0xA2);
            out.extend_from_slice(&v.to_be_bytes());
        }
        fn uint32(out: &mut Vec<u8>, v: u32) {
            out.push(0xC4);
            out.extend_from_slice(&v.to_be_bytes());
        }
        fn uint64(out: &mut Vec<u8>, v: u64) {
            out.extend_from_slice(&[0x08, 9 - 7]);
            out.extend_from_slice(&v.to_be_bytes());
        }
        fn names_map(out: &mut Vec<u8>, zh: Option<&str>, en: &str) {
            if let Some(zh) = zh {
                map(out, 2);
                text(out, "en");
                text(out, en);
                text(out, "zh-CN");
                text(out, zh);
            } else {
                map(out, 1);
                text(out, "en");
                text(out, en);
            }
        }
        fn city_record(
            iso: &str,
            country_zh: Option<&str>,
            country_en: &str,
            region_zh: Option<&str>,
            region_en: Option<&str>,
            city_zh: Option<&str>,
            city_en: Option<&str>,
        ) -> Vec<u8> {
            let mut d = Vec::new();
            let count = 1 + u8::from(region_en.is_some()) + u8::from(city_en.is_some());
            map(&mut d, count);
            text(&mut d, "country");
            map(&mut d, 2);
            text(&mut d, "iso_code");
            text(&mut d, iso);
            text(&mut d, "names");
            names_map(&mut d, country_zh, country_en);
            if let Some(ren) = region_en {
                text(&mut d, "subdivisions");
                array(&mut d, 1);
                map(&mut d, 1);
                text(&mut d, "names");
                names_map(&mut d, region_zh, ren);
            }
            if let Some(cen) = city_en {
                text(&mut d, "city");
                map(&mut d, 1);
                text(&mut d, "names");
                names_map(&mut d, city_zh, cen);
            }
            d
        }

        // Two-bit prefix tree (3 internal nodes: 0 -> [1, 2]):
        // 00.. (e.g. 14.20.0.1)  -> CN (zh-CN + en)
        // 01.. (e.g. 103.10.0.1) -> HK (zh-CN + en, NonMainland!)
        // 10.. (e.g. 140.82.0.1) -> US (en-only fallback)
        // 11.. (e.g. 203.0.113.1)-> TW (NonMainland!)
        let cn = city_record(
            "CN",
            Some("中国"),
            "China",
            Some("广东省"),
            Some("Guangdong"),
            Some("深圳市"),
            Some("Shenzhen"),
        );
        let hk = city_record(
            "HK",
            Some("香港"),
            "Hong Kong",
            None,
            None,
            Some("香港"),
            Some("Hong Kong"),
        );
        let us = city_record(
            "US",
            None,
            "United States",
            None,
            Some("Texas"),
            None,
            Some("Houston"),
        );
        let tw = city_record(
            "TW",
            Some("台湾"),
            "Taiwan",
            None,
            None,
            Some("台北市"),
            Some("Taipei"),
        );

        let node_count: u32 = 3;
        let o_cn = node_count + 16;
        let o_hk = o_cn + cn.len() as u32;
        let o_us = o_hk + hk.len() as u32;
        let o_tw = o_us + us.len() as u32;
        let mut db = Vec::new();
        // node 0: bit0 == 0 -> node 1, bit0 == 1 -> node 2
        db.extend_from_slice(&1u32.to_be_bytes()[1..]);
        db.extend_from_slice(&2u32.to_be_bytes()[1..]);
        // node 1: 00 -> cn, 01 -> hk
        db.extend_from_slice(&o_cn.to_be_bytes()[1..]);
        db.extend_from_slice(&o_hk.to_be_bytes()[1..]);
        // node 2: 10 -> us, 11 -> tw
        db.extend_from_slice(&o_us.to_be_bytes()[1..]);
        db.extend_from_slice(&o_tw.to_be_bytes()[1..]);
        db.extend_from_slice(&[0; 16]);
        db.extend_from_slice(&cn);
        db.extend_from_slice(&hk);
        db.extend_from_slice(&us);
        db.extend_from_slice(&tw);
        db.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        map(&mut db, 9);
        text(&mut db, "binary_format_major_version");
        uint16(&mut db, 2);
        text(&mut db, "binary_format_minor_version");
        uint16(&mut db, 0);
        text(&mut db, "build_epoch");
        uint64(&mut db, 1_790_812_800);
        text(&mut db, "database_type");
        text(&mut db, "DBIP-City-Lite");
        text(&mut db, "description");
        map(&mut db, 1);
        text(&mut db, "en");
        text(&mut db, "city fixture");
        text(&mut db, "ip_version");
        uint16(&mut db, 4);
        text(&mut db, "languages");
        array(&mut db, 2);
        text(&mut db, "en");
        text(&mut db, "zh-CN");
        text(&mut db, "node_count");
        uint32(&mut db, node_count);
        text(&mut db, "record_size");
        uint16(&mut db, 24);

        let dir = tempfile::tempdir().unwrap();
        let city_path = dir.path().join("dbip-city-lite.mmdb");
        std::fs::write(&city_path, db).unwrap();
        let g = GeoIp::open(city_path.to_str());
        assert_eq!(g.database(), Some("DBIP-City-Lite"));

        let loc_cn = g.lookup_location("14.20.0.1".parse().unwrap());
        assert_eq!(
            loc_cn,
            GeoIpLocation {
                country_code: Some("CN".into()),
                country: Some("中国".into()),
                region: Some("广东省".into()),
                city: Some("深圳市".into()),
                lat: None,
                lon: None,
                accuracy_radius_km: None,
                geo_level: Some(GeoLevel::City),
            }
        );
        assert_eq!(g.zone_of_ip("14.20.0.1".parse().unwrap()), Some(Mainland));

        let loc_hk = g.lookup_location("103.10.0.1".parse().unwrap());
        assert_eq!(loc_hk.country_code.as_deref(), Some("HK"));
        assert_eq!(loc_hk.country.as_deref(), Some("香港"));
        assert_eq!(loc_hk.city.as_deref(), Some("香港"));
        assert_eq!(loc_hk.geo_level, Some(GeoLevel::City));
        assert_eq!(
            g.zone_of_ip("103.10.0.1".parse().unwrap()),
            Some(NonMainland),
            "HK must classify as NonMainland"
        );
        assert_eq!(
            g.zone_of_ip("203.0.113.1".parse().unwrap()),
            Some(NonMainland),
            "TW must classify as NonMainland"
        );

        let loc_us = g.lookup_location("140.82.0.1".parse().unwrap());
        assert_eq!(
            loc_us,
            GeoIpLocation {
                country_code: Some("US".into()),
                country: Some("United States".into()),
                region: Some("Texas".into()),
                city: Some("Houston".into()),
                lat: None,
                lon: None,
                accuracy_radius_km: None,
                geo_level: Some(GeoLevel::City),
            }
        );
        assert_eq!(
            g.zone_of_ip("140.82.0.1".parse().unwrap()),
            Some(NonMainland)
        );
        assert_eq!(
            g.lookup_location("127.0.0.1".parse().unwrap()),
            GeoIpLocation::default()
        );

        // Country-only MMDB fallback still extracts country_code and classifies zones.
        let country_path = dir.path().join("dbip-country-lite.mmdb");
        std::fs::write(&country_path, tiny_country_mmdb("DBIP-Country-Lite")).unwrap();
        let gc = GeoIp::open(country_path.to_str());
        let loc_country_only = gc.lookup_location("8.8.8.8".parse().unwrap());
        assert_eq!(loc_country_only.country_code.as_deref(), Some("US"));
        assert_eq!(loc_country_only.region, None);
        assert_eq!(loc_country_only.city, None);
        assert_eq!(loc_country_only.lat, None);
        assert_eq!(loc_country_only.lon, None);
        assert_eq!(loc_country_only.accuracy_radius_km, None);
        assert_eq!(loc_country_only.geo_level, Some(GeoLevel::Country));
        assert_eq!(gc.zone_of_ip("8.8.8.8".parse().unwrap()), Some(NonMainland));
    }

    /// Build a minimal IPv4 MaxMind DB v2 from exact `(Ipv4Addr, record_bytes)` entries.
    fn build_ipv4_mmdb(database_type: &str, entries: &[(std::net::Ipv4Addr, Vec<u8>)]) -> Vec<u8> {
        fn text(out: &mut Vec<u8>, v: &str) {
            assert!(v.len() < 29);
            out.push(0x40 | v.len() as u8);
            out.extend_from_slice(v.as_bytes());
        }
        fn map(out: &mut Vec<u8>, entries: u8) {
            out.push(0xE0 | entries);
        }
        fn array(out: &mut Vec<u8>, entries: u8) {
            out.extend_from_slice(&[entries, 11 - 7]);
        }
        fn uint16(out: &mut Vec<u8>, v: u16) {
            out.push(0xA2);
            out.extend_from_slice(&v.to_be_bytes());
        }
        fn uint32(out: &mut Vec<u8>, v: u32) {
            out.push(0xC4);
            out.extend_from_slice(&v.to_be_bytes());
        }
        fn uint64(out: &mut Vec<u8>, v: u64) {
            out.extend_from_slice(&[0x08, 9 - 7]);
            out.extend_from_slice(&v.to_be_bytes());
        }

        // Binary trie: each node has [left, right] where `None` means "missing",
        // `Some(NodeRef::Internal(idx))` points to another node, and
        // `Some(NodeRef::Leaf(entry_idx))` points to an entry in `entries`.
        #[derive(Clone, Copy)]
        enum NodeRef {
            Internal(usize),
            Leaf(usize),
        }
        let mut nodes: Vec<[Option<NodeRef>; 2]> = vec![[None, None]];
        for (entry_idx, (ip, _)) in entries.iter().enumerate() {
            let bits = u32::from(*ip);
            let mut cur = 0usize;
            for shift in (0..32).rev() {
                let bit = ((bits >> shift) & 1) as usize;
                if shift == 0 {
                    nodes[cur][bit] = Some(NodeRef::Leaf(entry_idx));
                } else {
                    match nodes[cur][bit] {
                        Some(NodeRef::Internal(next)) => cur = next,
                        _ => {
                            let next = nodes.len();
                            nodes.push([None, None]);
                            nodes[cur][bit] = Some(NodeRef::Internal(next));
                            cur = next;
                        }
                    }
                }
            }
        }

        let node_count = nodes.len() as u32;
        let mut offsets = Vec::with_capacity(entries.len());
        let mut data_section = Vec::new();
        for (_, rec) in entries {
            offsets.push(node_count + 16 + data_section.len() as u32);
            data_section.extend_from_slice(rec);
        }

        let mut db = Vec::new();
        for pair in &nodes {
            for slot in pair {
                let val: u32 = match slot {
                    None => node_count, // MMDB sentinel: IP not found
                    Some(NodeRef::Internal(i)) => *i as u32,
                    Some(NodeRef::Leaf(i)) => offsets[*i],
                };
                db.extend_from_slice(&val.to_be_bytes()[1..]);
            }
        }
        db.extend_from_slice(&[0; 16]);
        db.extend_from_slice(&data_section);
        db.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        map(&mut db, 9);
        text(&mut db, "binary_format_major_version");
        uint16(&mut db, 2);
        text(&mut db, "binary_format_minor_version");
        uint16(&mut db, 0);
        text(&mut db, "build_epoch");
        uint64(&mut db, 1_790_812_800);
        text(&mut db, "database_type");
        text(&mut db, database_type);
        text(&mut db, "description");
        map(&mut db, 1);
        text(&mut db, "en");
        text(&mut db, "coords fixture");
        text(&mut db, "ip_version");
        uint16(&mut db, 4);
        text(&mut db, "languages");
        array(&mut db, 2);
        text(&mut db, "en");
        text(&mut db, "zh-CN");
        text(&mut db, "node_count");
        uint32(&mut db, node_count);
        text(&mut db, "record_size");
        uint16(&mut db, 24);
        db
    }

    struct CityRecordSpec<'a> {
        iso: Option<&'a str>,
        country: Option<(Option<&'a str>, &'a str)>,
        region: Option<(Option<&'a str>, &'a str)>,
        city: Option<(Option<&'a str>, &'a str)>,
        location: Option<(Option<f64>, Option<f64>, Option<u16>)>,
    }

    fn encode_mmdb_city_record(spec: CityRecordSpec<'_>) -> Vec<u8> {
        fn text(out: &mut Vec<u8>, v: &str) {
            assert!(v.len() < 29);
            out.push(0x40 | v.len() as u8);
            out.extend_from_slice(v.as_bytes());
        }
        fn map(out: &mut Vec<u8>, entries: u8) {
            out.push(0xE0 | entries);
        }
        fn array(out: &mut Vec<u8>, entries: u8) {
            out.extend_from_slice(&[entries, 11 - 7]);
        }
        fn uint16(out: &mut Vec<u8>, v: u16) {
            out.push(0xA2);
            out.extend_from_slice(&v.to_be_bytes());
        }
        fn double(out: &mut Vec<u8>, v: f64) {
            out.push(0x68);
            out.extend_from_slice(&v.to_be_bytes());
        }
        fn names_map(out: &mut Vec<u8>, zh: Option<&str>, en: &str) {
            if let Some(zh) = zh {
                map(out, 2);
                text(out, "en");
                text(out, en);
                text(out, "zh-CN");
                text(out, zh);
            } else {
                map(out, 1);
                text(out, "en");
                text(out, en);
            }
        }

        let has_country = spec.iso.is_some() || spec.country.is_some();
        let count = u8::from(has_country)
            + u8::from(spec.region.is_some())
            + u8::from(spec.city.is_some())
            + u8::from(spec.location.is_some());
        let mut d = Vec::new();
        map(&mut d, count);
        if has_country {
            text(&mut d, "country");
            let c_fields = u8::from(spec.iso.is_some()) + u8::from(spec.country.is_some());
            map(&mut d, c_fields);
            if let Some(code) = spec.iso {
                text(&mut d, "iso_code");
                text(&mut d, code);
            }
            if let Some((czh, cen)) = spec.country {
                text(&mut d, "names");
                names_map(&mut d, czh, cen);
            }
        }
        if let Some((rzh, ren)) = spec.region {
            text(&mut d, "subdivisions");
            array(&mut d, 1);
            map(&mut d, 1);
            text(&mut d, "names");
            names_map(&mut d, rzh, ren);
        }
        if let Some((czh, cen)) = spec.city {
            text(&mut d, "city");
            map(&mut d, 1);
            text(&mut d, "names");
            names_map(&mut d, czh, cen);
        }
        if let Some((lat, lon, acc)) = spec.location {
            text(&mut d, "location");
            let l_fields =
                u8::from(lat.is_some()) + u8::from(lon.is_some()) + u8::from(acc.is_some());
            map(&mut d, l_fields);
            if let Some(v) = lat {
                text(&mut d, "latitude");
                double(&mut d, v);
            }
            if let Some(v) = lon {
                text(&mut d, "longitude");
                double(&mut d, v);
            }
            if let Some(v) = acc {
                text(&mut d, "accuracy_radius");
                uint16(&mut d, v);
            }
        }
        d
    }

    #[test]
    fn geoip_location_emits_honest_coords_accuracy_and_geo_level_tiers() {
        let entries = vec![
            // Full city + coords + accuracy_radius -> Coords
            (
                "192.0.2.10".parse().unwrap(),
                encode_mmdb_city_record(CityRecordSpec {
                    iso: Some("CN"),
                    country: Some((Some("中国"), "China")),
                    region: Some((Some("广东省"), "Guangdong")),
                    city: Some((Some("深圳市"), "Shenzhen")),
                    location: Some((Some(22.5431), Some(114.0579), Some(50))),
                }),
            ),
            // City-state + coords without accuracy_radius (DBIP-City-Lite shape) -> Coords
            (
                "192.0.2.20".parse().unwrap(),
                encode_mmdb_city_record(CityRecordSpec {
                    iso: Some("HK"),
                    country: Some((Some("香港"), "Hong Kong")),
                    region: None,
                    city: Some((Some("香港"), "Hong Kong")),
                    location: Some((Some(22.3193), Some(114.1694), None)),
                }),
            ),
            // City + coords with accuracy_radius = 0 -> Coords with accuracy_radius_km = None
            (
                "192.0.2.21".parse().unwrap(),
                encode_mmdb_city_record(CityRecordSpec {
                    iso: Some("JP"),
                    country: Some((Some("日本"), "Japan")),
                    region: Some((Some("东京都"), "Tokyo")),
                    city: Some((Some("东京"), "Tokyo")),
                    location: Some((Some(35.6895), Some(139.6917), Some(0))),
                }),
            ),
            // City without location -> City, no coords
            (
                "198.51.100.10".parse().unwrap(),
                encode_mmdb_city_record(CityRecordSpec {
                    iso: Some("US"),
                    country: Some((None, "United States")),
                    region: Some((None, "Texas")),
                    city: Some((None, "Houston")),
                    location: None,
                }),
            ),
            // Region-only WITH province centroid coords -> Region, centroid suppressed!
            (
                "198.51.100.20".parse().unwrap(),
                encode_mmdb_city_record(CityRecordSpec {
                    iso: Some("CN"),
                    country: Some((Some("中国"), "China")),
                    region: Some((Some("广东省"), "Guangdong")),
                    city: None,
                    location: Some((Some(23.1291), Some(113.2644), Some(200))),
                }),
            ),
            // Country-only WITH GeoLite2 country centroid + 1000 km radius -> Country, centroid suppressed!
            (
                "203.0.113.10".parse().unwrap(),
                encode_mmdb_city_record(CityRecordSpec {
                    iso: Some("US"),
                    country: Some((None, "United States")),
                    region: None,
                    city: None,
                    location: Some((Some(37.751), Some(-97.822), Some(1000))),
                }),
            ),
            // Continent/bare-location record with no country/region/city -> None
            (
                "203.0.113.11".parse().unwrap(),
                encode_mmdb_city_record(CityRecordSpec {
                    iso: None,
                    country: None,
                    region: None,
                    city: None,
                    location: Some((Some(47.0), Some(8.0), Some(1000))),
                }),
            ),
        ];

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("city-coords.mmdb");
        std::fs::write(&path, build_ipv4_mmdb("GeoLite2-City", &entries)).unwrap();
        let g = GeoIp::open(path.to_str());

        // 1. Full city + coords + accuracy_radius
        let loc = g.lookup_location("192.0.2.10".parse().unwrap());
        assert_eq!(
            loc,
            GeoIpLocation {
                country_code: Some("CN".into()),
                country: Some("中国".into()),
                region: Some("广东省".into()),
                city: Some("深圳市".into()),
                lat: Some(22.5431),
                lon: Some(114.0579),
                accuracy_radius_km: Some(50),
                geo_level: Some(GeoLevel::Coords),
            }
        );

        // 2. City-state + coords without accuracy_radius
        let hk = g.lookup_location("192.0.2.20".parse().unwrap());
        assert_eq!(hk.lat, Some(22.3193));
        assert_eq!(hk.lon, Some(114.1694));
        assert_eq!(hk.accuracy_radius_km, None);
        assert_eq!(hk.geo_level, Some(GeoLevel::Coords));

        // 3. Zero accuracy_radius filtered to None while keeping Coords
        let jp = g.lookup_location("192.0.2.21".parse().unwrap());
        assert_eq!(jp.lat, Some(35.6895));
        assert_eq!(jp.lon, Some(139.6917));
        assert_eq!(jp.accuracy_radius_km, None);
        assert_eq!(jp.geo_level, Some(GeoLevel::Coords));

        // 4. City without location -> City
        let city_only = g.lookup_location("198.51.100.10".parse().unwrap());
        assert_eq!(city_only.city.as_deref(), Some("Houston"));
        assert_eq!(city_only.lat, None);
        assert_eq!(city_only.lon, None);
        assert_eq!(city_only.accuracy_radius_km, None);
        assert_eq!(city_only.geo_level, Some(GeoLevel::City));

        // 5. Region-only with province centroid -> Region, coords suppressed
        let region_only = g.lookup_location("198.51.100.20".parse().unwrap());
        assert_eq!(region_only.region.as_deref(), Some("广东省"));
        assert_eq!(region_only.city, None);
        assert_eq!(region_only.lat, None);
        assert_eq!(region_only.lon, None);
        assert_eq!(region_only.accuracy_radius_km, None);
        assert_eq!(region_only.geo_level, Some(GeoLevel::Region));

        // 6. Country-only with 1000 km centroid -> Country, coords suppressed
        let country_only = g.lookup_location("203.0.113.10".parse().unwrap());
        assert_eq!(country_only.country_code.as_deref(), Some("US"));
        assert_eq!(country_only.region, None);
        assert_eq!(country_only.city, None);
        assert_eq!(country_only.lat, None);
        assert_eq!(country_only.lon, None);
        assert_eq!(country_only.accuracy_radius_km, None);
        assert_eq!(country_only.geo_level, Some(GeoLevel::Country));

        // 7. Bare coords without admin entity -> Default (all None)
        assert_eq!(
            g.lookup_location("203.0.113.11".parse().unwrap()),
            GeoIpLocation::default()
        );

        // 8. IP not in MMDB, private/CGNAT/loopback IPs, or disabled GeoIp -> all None
        for ip in ["203.0.113.99", "10.0.0.1", "100.64.0.1", "127.0.0.1"] {
            assert_eq!(
                g.lookup_location(ip.parse().unwrap()),
                GeoIpLocation::default(),
                "expected empty GeoIpLocation for {ip}"
            );
        }
        assert_eq!(
            GeoIp::open(None).lookup_location("192.0.2.10".parse().unwrap()),
            GeoIpLocation::default()
        );

        // 9. `effective_geo_level` falls back to Country only when MMDB yielded None
        assert_eq!(loc.effective_geo_level(Some("CN")), Some(GeoLevel::Coords));
        assert_eq!(
            GeoIpLocation::default().effective_geo_level(Some("CN")),
            Some(GeoLevel::Country)
        );
        assert_eq!(
            GeoIpLocation::default().effective_geo_level(Some("  ")),
            None
        );
        assert_eq!(GeoIpLocation::default().effective_geo_level(None), None);
    }

    #[test]
    fn geoip_location_rejects_invalid_nan_out_of_range_and_null_island_coords() {
        let austin_with = |location| {
            encode_mmdb_city_record(CityRecordSpec {
                iso: Some("US"),
                country: Some((None, "United States")),
                region: Some((None, "Texas")),
                city: Some((None, "Austin")),
                location: Some(location),
            })
        };
        let entries = vec![
            (
                "192.0.2.1".parse().unwrap(),
                austin_with((Some(f64::NAN), Some(-97.7431), Some(20))),
            ),
            (
                "192.0.2.2".parse().unwrap(),
                austin_with((Some(f64::INFINITY), Some(-97.7431), Some(20))),
            ),
            (
                "192.0.2.3".parse().unwrap(),
                austin_with((Some(90.001), Some(-97.7431), Some(20))),
            ),
            (
                "192.0.2.4".parse().unwrap(),
                austin_with((Some(-91.0), Some(-97.7431), Some(20))),
            ),
            (
                "192.0.2.5".parse().unwrap(),
                austin_with((Some(30.2672), Some(180.5), Some(20))),
            ),
            (
                "192.0.2.6".parse().unwrap(),
                austin_with((Some(30.2672), Some(-181.0), Some(20))),
            ),
            (
                "192.0.2.7".parse().unwrap(),
                austin_with((Some(30.2672), None, Some(20))),
            ),
            (
                "192.0.2.8".parse().unwrap(),
                austin_with((Some(0.0), Some(0.0), Some(20))),
            ),
            // Valid equator coordinate with negative-zero lat normalized to +0.0
            (
                "192.0.2.9".parse().unwrap(),
                encode_mmdb_city_record(CityRecordSpec {
                    iso: Some("SG"),
                    country: Some((Some("新加坡"), "Singapore")),
                    region: None,
                    city: Some((Some("新加坡"), "Singapore")),
                    location: Some((Some(-0.0), Some(103.8198), Some(10))),
                }),
            ),
        ];

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("invalid-coords.mmdb");
        std::fs::write(&path, build_ipv4_mmdb("GeoLite2-City", &entries)).unwrap();
        let g = GeoIp::open(path.to_str());

        for last_octet in 1..=8 {
            let ip: IpAddr = format!("192.0.2.{last_octet}").parse().unwrap();
            let loc = g.lookup_location(ip);
            assert_eq!(loc.city.as_deref(), Some("Austin"), "for {ip}");
            assert_eq!(loc.lat, None, "invalid lat must be rejected for {ip}");
            assert_eq!(loc.lon, None, "invalid lon must be rejected for {ip}");
            assert_eq!(
                loc.accuracy_radius_km, None,
                "accuracy_radius_km must be dropped when coords rejected for {ip}"
            );
            assert_eq!(
                loc.geo_level,
                Some(GeoLevel::City),
                "must downgrade honestly to City for {ip}"
            );
        }

        let sg = g.lookup_location("192.0.2.9".parse().unwrap());
        assert_eq!(sg.lat, Some(0.0));
        assert!(sg.lat.unwrap().is_sign_positive());
        assert_eq!(sg.lon, Some(103.8198));
        assert_eq!(sg.accuracy_radius_km, Some(10));
        assert_eq!(sg.geo_level, Some(GeoLevel::Coords));

        // Direct boundary checks on valid_wgs84_coords
        assert_eq!(
            valid_wgs84_coords(Some(90.0), Some(180.0)),
            Some((90.0, 180.0))
        );
        assert_eq!(
            valid_wgs84_coords(Some(-90.0), Some(-180.0)),
            Some((-90.0, -180.0))
        );
        assert_eq!(
            valid_wgs84_coords(Some(51.5074), Some(0.0)),
            Some((51.5074, 0.0))
        );
        assert_eq!(valid_wgs84_coords(Some(f64::NEG_INFINITY), Some(0.0)), None);
        assert_eq!(valid_wgs84_coords(Some(-0.0), Some(-0.0)), None);

        // Serialization omits None precision fields cleanly
        let empty_json = serde_json::to_value(GeoIpLocation::default()).unwrap();
        for key in ["lat", "lon", "accuracy_radius_km", "geo_level"] {
            assert!(empty_json.get(key).is_none());
        }
    }

    #[test]
    fn geoip_build_date_reads_as_a_date() {
        assert_eq!(built_on(1_790_812_800), "2026-10-01");
        assert_eq!(built_on(0), "1970-01-01");
        // Out of `DateTime`'s range: still logged, never a panic.
        assert_eq!(built_on(u64::MAX), format!("epoch {}", u64::MAX));
    }
}
