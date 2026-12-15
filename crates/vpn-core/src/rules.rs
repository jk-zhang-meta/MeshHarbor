//! Clash & Shadowrocket compatible split-routing rule engine.
//!
//! Supports `Rule`, `Global`, and `Direct` modes and rule types:
//! `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-GLOB`, `DOMAIN-REGEX`
//! (safe zero-dependency glob subset), `IP-CIDR`, `IP-CIDR6`,
//! `GEOIP`, `GEOSITE`, and `MATCH` (or Shadowrocket `FINAL`).
//!
//! Always enforces non-overridable safety bypasses for loopback (`127.0.0.0/8`, `::1`),
//! link-local (`169.254.0.0/16`, `fe80::/10`), overlay CGNAT (`100.64.0.0/10`),
//! configured control-plane hosts, and active Entry/Exit transport IPs.

use std::net::IpAddr;

use anyhow::{Result, bail};
use ipnet::IpNet;

use crate::geoip_cn;
use crate::geosite;
use crate::types::RouteMode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleAction {
    Direct,
    Reject,
    /// Target policy group or outbound name (e.g. `"Proxy"`, `"🚀 节点选择"`, `"MeshHarbor Exit"`).
    Target(String),
}

impl RuleAction {
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("DIRECT") {
            Self::Direct
        } else if trimmed.eq_ignore_ascii_case("REJECT")
            || trimmed.eq_ignore_ascii_case("REJECT-DROP")
        {
            Self::Reject
        } else {
            Self::Target(trimmed.to_string())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleKind {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    /// Zero-dependency wildcard/glob pattern (`*` = 0+ chars, `?` = 1 non-dot char,
    /// leading `+.` = root or dot-aligned subdomain match).
    DomainGlob(String),
    IpCidr { net: IpNet, no_resolve: bool },
    GeoIp { code: String, no_resolve: bool },
    GeoSite(String),
    Match,
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub kind: RuleKind,
    pub action: RuleAction,
}

impl Rule {
    pub fn parse(line: &str) -> Result<Self> {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            bail!("empty or comment rule");
        }
        if trimmed.chars().any(char::is_control) {
            bail!("rule contains control characters: '{line}'");
        }
        let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        let rule_type = parts[0].to_ascii_uppercase();

        match rule_type.as_str() {
            "MATCH" | "FINAL" => {
                if parts.len() != 2 || parts[1].is_empty() {
                    bail!("MATCH rule requires exactly 2 non-empty fields: '{line}'");
                }
                Ok(Self {
                    kind: RuleKind::Match,
                    action: RuleAction::parse(parts[1]),
                })
            }
            "DOMAIN" => {
                if parts.len() != 3 || parts[1].is_empty() || parts[2].is_empty() {
                    bail!("DOMAIN rule requires 3 non-empty fields: '{line}'");
                }
                let dom = parts[1].trim_end_matches('.').to_ascii_lowercase();
                if dom.is_empty() {
                    bail!("empty DOMAIN value in '{line}'");
                }
                Ok(Self {
                    kind: RuleKind::Domain(dom),
                    action: RuleAction::parse(parts[2]),
                })
            }
            "DOMAIN-SUFFIX" => {
                if parts.len() != 3 || parts[1].is_empty() || parts[2].is_empty() {
                    bail!("DOMAIN-SUFFIX rule requires 3 non-empty fields: '{line}'");
                }
                let suffix = parts[1]
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if suffix.is_empty() {
                    bail!("empty DOMAIN-SUFFIX value in '{line}'");
                }
                Ok(Self {
                    kind: RuleKind::DomainSuffix(suffix),
                    action: RuleAction::parse(parts[2]),
                })
            }
            "DOMAIN-KEYWORD" => {
                if parts.len() != 3 || parts[1].is_empty() || parts[2].is_empty() {
                    bail!("DOMAIN-KEYWORD rule requires 3 non-empty fields: '{line}'");
                }
                Ok(Self {
                    kind: RuleKind::DomainKeyword(parts[1].to_ascii_lowercase()),
                    action: RuleAction::parse(parts[2]),
                })
            }
            "DOMAIN-GLOB" => {
                if parts.len() != 3 || parts[1].is_empty() || parts[2].is_empty() {
                    bail!("DOMAIN-GLOB rule requires 3 non-empty fields: '{line}'");
                }
                let pat = parts[1].trim_end_matches('.').to_ascii_lowercase();
                if pat.is_empty() {
                    bail!("empty DOMAIN-GLOB pattern in '{line}'");
                }
                Ok(Self {
                    kind: RuleKind::DomainGlob(pat),
                    action: RuleAction::parse(parts[2]),
                })
            }
            "DOMAIN-REGEX" => {
                if parts.len() != 3 || parts[1].is_empty() || parts[2].is_empty() {
                    bail!("DOMAIN-REGEX rule requires 3 non-empty fields: '{line}'");
                }
                let glob = clashmeta_regex_to_glob(parts[1]).ok_or_else(|| {
                    anyhow::anyhow!("unsupported DOMAIN-REGEX pattern '{}'", parts[1])
                })?;
                Ok(Self {
                    kind: RuleKind::DomainGlob(glob),
                    action: RuleAction::parse(parts[2]),
                })
            }
            "IP-CIDR" | "IP-CIDR6" => {
                if parts.len() < 3 || parts.len() > 4 || parts[1].is_empty() || parts[2].is_empty()
                {
                    bail!("{rule_type} rule requires 3 fields (optional no-resolve): '{line}'");
                }
                let net: IpNet = parts[1]
                    .parse()
                    .map_err(|e| anyhow::anyhow!("invalid CIDR '{}': {e}", parts[1]))?;
                let no_resolve = match parts.get(3) {
                    None => false,
                    Some(opt) if opt.eq_ignore_ascii_case("no-resolve") => true,
                    Some(other) => bail!("unsupported {rule_type} option '{other}' in '{line}'"),
                };
                Ok(Self {
                    kind: RuleKind::IpCidr { net, no_resolve },
                    action: RuleAction::parse(parts[2]),
                })
            }
            "GEOIP" => {
                if parts.len() < 3 || parts.len() > 4 || parts[1].is_empty() || parts[2].is_empty()
                {
                    bail!("GEOIP rule requires 3 fields (optional no-resolve): '{line}'");
                }
                let no_resolve = match parts.get(3) {
                    None => false,
                    Some(opt) if opt.eq_ignore_ascii_case("no-resolve") => true,
                    Some(other) => bail!("unsupported GEOIP option '{other}' in '{line}'"),
                };
                Ok(Self {
                    kind: RuleKind::GeoIp {
                        code: parts[1].to_ascii_uppercase(),
                        no_resolve,
                    },
                    action: RuleAction::parse(parts[2]),
                })
            }
            "GEOSITE" => {
                if parts.len() != 3 || parts[1].is_empty() || parts[2].is_empty() {
                    bail!("GEOSITE rule requires 3 non-empty fields: '{line}'");
                }
                Ok(Self {
                    kind: RuleKind::GeoSite(parts[1].to_ascii_lowercase()),
                    action: RuleAction::parse(parts[2]),
                })
            }
            other => bail!("unsupported rule type '{other}' in '{line}'"),
        }
    }

    pub fn matches(&self, domain: Option<&str>, ip: Option<IpAddr>) -> bool {
        match &self.kind {
            RuleKind::Domain(d) => domain.is_some_and(|q| q == d),
            RuleKind::DomainSuffix(suffix) => domain.is_some_and(|q| {
                q == suffix
                    || (q.len() > suffix.len()
                        && q.ends_with(suffix.as_str())
                        && q.as_bytes()[q.len() - suffix.len() - 1] == b'.')
            }),
            RuleKind::DomainKeyword(kw) => domain.is_some_and(|q| q.contains(kw.as_str())),
            RuleKind::DomainGlob(pat) => domain.is_some_and(|q| domain_matches_glob(q, pat)),
            RuleKind::IpCidr { net, .. } => ip.is_some_and(|addr| net.contains(&addr)),
            RuleKind::GeoIp { code, .. } => ip.is_some_and(|addr| geoip_cn::match_geoip(code, addr)),
            RuleKind::GeoSite(cat) => domain.is_some_and(|q| geosite::match_geosite(cat, q)),
            RuleKind::Match => true,
        }
    }
}

/// Non-overridable bypass targets (control-plane hosts, Entry/Exit transport IPs).
#[derive(Debug, Clone, Default)]
pub struct SafetyBypassSet {
    pub domains: Vec<String>,
    pub ips: Vec<IpAddr>,
    pub cidrs: Vec<IpNet>,
}

impl SafetyBypassSet {
    pub fn matches(&self, domain: Option<&str>, ip: Option<IpAddr>) -> bool {
        if let Some(addr) = ip {
            if geoip_cn::is_safety_bypass_ip(addr)
                || self.ips.contains(&addr)
                || self.cidrs.iter().any(|c| c.contains(&addr))
            {
                return true;
            }
        }
        if let Some(dom) = domain {
            if self.domains.iter().any(|d| d == dom) {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone)]
pub struct RuleEngine {
    route_mode: RouteMode,
    active_group: String,
    enable_adblock: bool,
    safety_bypasses: SafetyBypassSet,
    rules: Vec<Rule>,
}

impl RuleEngine {
    pub fn build(
        route_mode: RouteMode,
        active_group: String,
        enable_adblock: bool,
        custom_rules: &[String],
        profile_rules: &[String],
    ) -> Self {
        Self::build_with_safety(
            route_mode,
            active_group,
            enable_adblock,
            SafetyBypassSet::default(),
            custom_rules,
            profile_rules,
        )
    }

    pub fn build_with_safety(
        route_mode: RouteMode,
        active_group: String,
        enable_adblock: bool,
        mut safety_bypasses: SafetyBypassSet,
        custom_rules: &[String],
        profile_rules: &[String],
    ) -> Self {
        for d in &mut safety_bypasses.domains {
            *d = d.trim().trim_end_matches('.').to_ascii_lowercase();
        }
        let mut rules = Vec::with_capacity(custom_rules.len() + profile_rules.len() + 12);

        for raw in custom_rules {
            if let Ok(r) = Rule::parse(raw) {
                rules.push(r);
            }
        }
        for raw in profile_rules {
            if let Ok(r) = Rule::parse(raw) {
                rules.push(r);
            }
        }

        let has_match = rules.iter().any(|r| matches!(r.kind, RuleKind::Match));
        if !has_match {
            let defaults = [
                "GEOIP,PRIVATE,DIRECT,no-resolve",
                "GEOSITE,cn,DIRECT",
                "GEOIP,CN,DIRECT",
            ];
            for d in defaults {
                if let Ok(r) = Rule::parse(d) {
                    rules.push(r);
                }
            }
            rules.push(Rule {
                kind: RuleKind::Match,
                action: RuleAction::Target(active_group.clone()),
            });
        }

        Self {
            route_mode,
            active_group,
            enable_adblock,
            safety_bypasses,
            rules,
        }
    }

    pub fn route_mode(&self) -> RouteMode {
        self.route_mode
    }

    pub fn active_group(&self) -> &str {
        &self.active_group
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Evaluate routing action for a connection with optional domain (Fake-IP or SNI/Host)
    /// and optional real destination IP (pass `None` if IP is a Fake-IP).
    pub fn evaluate(&self, domain: Option<&str>, real_ip: Option<IpAddr>) -> RuleAction {
        let norm_domain = domain
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty());
        let dom_ref = norm_domain.as_deref();

        // 0. Non-overridable safety bypasses (127.0.0.0/8, 169.254.0.0/16, 100.64.0.0/10,
        //    control-plane host, active Entry/Exit transport IPs).
        if self.safety_bypasses.matches(dom_ref, real_ip) {
            return RuleAction::Direct;
        }

        // Connected private/LAN IPs go DIRECT (MeshHarbor advertised subnet routes are
        // intercepted upstream by `overlay.is_overlay_or_service_ip` before RuleEngine).
        if let Some(ip) = real_ip {
            if geoip_cn::is_private_ip(ip) {
                return RuleAction::Direct;
            }
        }

        if self.enable_adblock {
            if let Some(d) = dom_ref {
                if geosite::is_ad_domain(d) {
                    return RuleAction::Reject;
                }
            }
        }

        match self.route_mode {
            RouteMode::Direct => RuleAction::Direct,
            RouteMode::Global => RuleAction::Target(self.active_group.clone()),
            RouteMode::Rule => {
                for rule in &self.rules {
                    if rule.matches(dom_ref, real_ip) {
                        return rule.action.clone();
                    }
                }
                RuleAction::Target(self.active_group.clone())
            }
        }
    }

    pub fn evaluate_dns_domain(&self, domain: &str) -> RuleAction {
        self.evaluate(Some(domain), None)
    }
}

/// Convert safe ClashMeta `DOMAIN-REGEX` patterns (such as the AWS S3/NLB host regexes)
/// into a zero-dependency `DOMAIN-GLOB` pattern without pulling in the `regex` crate.
///
/// Supported syntax:
/// - Leading `(^|\.)` → `+.` (root or dot-aligned subdomain)
/// - Leading `^` and trailing `$` anchors
/// - Escaped dots `\.` → `.`
/// - `[0-9A-Za-z]{N}` / `[0-9a-zA-Z]{N}` / `[a-z0-9]{N}` → `N` copies of `?` (`1..=64`)
/// - `.+` → `?*`, `.*` → `*`
///
/// Returns `None` for any unhandled regex metacharacter so it fails closed safely.
pub fn clashmeta_regex_to_glob(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    if let Some(rest) = s.strip_prefix(r"(^|\.)") {
        out.push_str("+.");
        s = rest;
    } else if let Some(rest) = s.strip_prefix('^') {
        s = rest;
    }
    if let Some(rest) = s.strip_suffix('$') {
        s = rest;
    }

    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 1 >= bytes.len() {
                return None;
            }
            let next = bytes[i + 1] as char;
            match next {
                '.' | '-' | '_' => out.push(next.to_ascii_lowercase()),
                _ => return None,
            }
            i += 2;
        } else if bytes[i] == b'.' && i + 1 < bytes.len() && bytes[i + 1] == b'+' {
            out.push_str("?*");
            i += 2;
        } else if bytes[i] == b'.' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out.push('*');
            i += 2;
        } else if bytes[i] == b'[' {
            let rest = &s[i..];
            let close_bracket = rest.find(']')?;
            let class = &rest[1..close_bracket];
            if !matches!(
                class,
                "0-9A-Za-z" | "0-9a-zA-Z" | "A-Za-z0-9" | "a-zA-Z0-9" | "a-z0-9" | "0-9a-z"
            ) {
                return None;
            }
            let after_class = &rest[close_bracket + 1..];
            if let Some(after_brace) = after_class.strip_prefix('{') {
                let close_brace = after_brace.find('}')?;
                let count: usize = after_brace[..close_brace].parse().ok()?;
                if count == 0 || count > 64 {
                    return None;
                }
                for _ in 0..count {
                    out.push('?');
                }
                i += close_bracket + 1 + 1 + close_brace + 1;
            } else if after_class.starts_with('+') {
                out.push_str("?*");
                i += close_bracket + 2;
            } else if after_class.starts_with('*') {
                out.push('*');
                i += close_bracket + 2;
            } else {
                out.push('?');
                i += close_bracket + 1;
            }
        } else {
            let ch = bytes[i] as char;
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                out.push(ch.to_ascii_lowercase());
                i += 1;
            } else {
                return None;
            }
        }
    }
    if out.is_empty() || out == "+." {
        return None;
    }
    Some(out)
}

/// Match a normalized lowercase domain against a zero-dependency glob pattern.
///
/// - Leading `+.` matches either the full domain or any dot-aligned subdomain suffix.
/// - `*` matches zero or more bytes.
/// - `?` matches any single non-`.` byte.
pub fn domain_matches_glob(domain: &str, pattern: &str) -> bool {
    if let Some(rest) = pattern.strip_prefix("+.") {
        if glob_match_bytes(domain.as_bytes(), rest.as_bytes()) {
            return true;
        }
        for (idx, b) in domain.bytes().enumerate() {
            if b == b'.' && idx + 1 < domain.len() {
                if glob_match_bytes(&domain.as_bytes()[idx + 1..], rest.as_bytes()) {
                    return true;
                }
            }
        }
        false
    } else {
        glob_match_bytes(domain.as_bytes(), pattern.as_bytes())
    }
}

fn glob_match_bytes(text: &[u8], pat: &[u8]) -> bool {
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == text[ti] || (pat[pi] == b'?' && text[ti] != b'.')) {
            ti += 1;
            pi += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_mode_splits_cn_private_ads_and_overseas() {
        let engine = RuleEngine::build(
            RouteMode::Rule,
            "Proxy".to_string(),
            true,
            &[
                "DOMAIN,custom.direct.example,DIRECT".to_string(),
                "DOMAIN-KEYWORD,openai,AI-Group".to_string(),
                "IP-CIDR,203.0.113.0/24,REJECT,no-resolve".to_string(),
            ],
            &[],
        );

        assert_eq!(
            engine.evaluate(Some("ads.doubleclick.net"), None),
            RuleAction::Reject
        );
        assert_eq!(
            engine.evaluate(Some("custom.direct.example"), None),
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(Some("api.openai.com"), None),
            RuleAction::Target("AI-Group".to_string())
        );
        assert_eq!(
            engine.evaluate(None, Some("203.0.113.42".parse().unwrap())),
            RuleAction::Reject
        );
        assert_eq!(
            engine.evaluate(Some("weixin.qq.com"), None),
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(None, Some("223.5.5.5".parse().unwrap())),
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(None, Some("192.168.1.50".parse().unwrap())),
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(Some("github.com"), None),
            RuleAction::Target("Proxy".to_string())
        );
        assert_eq!(
            engine.evaluate(None, Some("8.8.8.8".parse().unwrap())),
            RuleAction::Target("Proxy".to_string())
        );
    }

    #[test]
    fn safety_bypasses_cannot_be_overridden_even_in_global_mode() {
        let safety = SafetyBypassSet {
            domains: vec!["ctrl.itachi.fans".into()],
            ips: vec!["203.0.113.10".parse().unwrap()],
            cidrs: vec![],
        };
        let engine = RuleEngine::build_with_safety(
            RouteMode::Global,
            "Proxy".into(),
            true,
            safety,
            &["DOMAIN,ctrl.itachi.fans,REJECT".into()],
            &[],
        );
        assert_eq!(
            engine.evaluate(Some("ctrl.itachi.fans"), None),
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(None, Some("203.0.113.10".parse().unwrap())),
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(None, Some("127.0.0.1".parse().unwrap())),
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(None, Some("100.64.0.1".parse().unwrap())),
            RuleAction::Direct
        );
    }

    #[test]
    fn domain_glob_and_clashmeta_aws_regex_patterns_match_strictly() {
        let g1 = clashmeta_regex_to_glob(
            r"^github-production-release-asset-[0-9A-Za-z]{6}\.s3\.amazonaws\.com$",
        )
        .unwrap();
        assert_eq!(g1, "github-production-release-asset-??????.s3.amazonaws.com");
        assert!(domain_matches_glob(
            "github-production-release-asset-2e65be.s3.amazonaws.com",
            &g1
        ));
        assert!(!domain_matches_glob(
            "github-production-release-asset-2e65b.s3.amazonaws.com",
            &g1
        ));
        assert!(!domain_matches_glob(
            "evil.github-production-release-asset-2e65be.s3.amazonaws.com",
            &g1
        ));

        let g2 = clashmeta_regex_to_glob(r"(^|\.)apiproxy-device-prod-nlb-.+\.amazonaws\.com$")
            .unwrap();
        assert!(domain_matches_glob(
            "apiproxy-device-prod-nlb-abc.us-east-1.amazonaws.com",
            &g2
        ));
        assert!(domain_matches_glob(
            "edge.apiproxy-device-prod-nlb-abc.us-east-1.amazonaws.com",
            &g2
        ));
        assert!(!domain_matches_glob(
            "unrelated-tenant.us-west-2.amazonaws.com",
            &g2
        ));

        let engine = RuleEngine::build(
            RouteMode::Rule,
            "Proxy".into(),
            false,
            &[
                r"DOMAIN-REGEX,(^|\.)dualstack\.ichnaea-web-.+\.amazonaws\.com$,🎬 Netflix".into(),
                "DOMAIN-GLOB,github-production-release-asset-??????.s3.amazonaws.com,🐱 GitHub"
                    .into(),
            ],
            &[],
        );
        assert_eq!(
            engine.evaluate(
                Some("dualstack.ichnaea-web-123.us-east-1.amazonaws.com"),
                None
            ),
            RuleAction::Target("🎬 Netflix".into())
        );
        assert_eq!(
            engine.evaluate(
                Some("github-production-release-asset-a1b2c3.s3.amazonaws.com"),
                None
            ),
            RuleAction::Target("🐱 GitHub".into())
        );
    }
}
