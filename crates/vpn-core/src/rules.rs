//! Clash & Shadowrocket compatible split-routing rule engine.
//!
//! Supports `Rule`, `Global`, and `Direct` modes and rule types:
//! `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `IP-CIDR6`,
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
        let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        let rule_type = parts[0].to_ascii_uppercase();

        match rule_type.as_str() {
            "MATCH" | "FINAL" => {
                if parts.len() < 2 {
                    bail!("MATCH rule missing target: '{line}'");
                }
                Ok(Self {
                    kind: RuleKind::Match,
                    action: RuleAction::parse(parts[1]),
                })
            }
            "DOMAIN" => {
                if parts.len() < 3 {
                    bail!("DOMAIN rule requires 3 fields: '{line}'");
                }
                Ok(Self {
                    kind: RuleKind::Domain(
                        parts[1].trim_end_matches('.').to_ascii_lowercase(),
                    ),
                    action: RuleAction::parse(parts[2]),
                })
            }
            "DOMAIN-SUFFIX" => {
                if parts.len() < 3 {
                    bail!("DOMAIN-SUFFIX rule requires 3 fields: '{line}'");
                }
                Ok(Self {
                    kind: RuleKind::DomainSuffix(
                        parts[1]
                            .trim_start_matches('.')
                            .trim_end_matches('.')
                            .to_ascii_lowercase(),
                    ),
                    action: RuleAction::parse(parts[2]),
                })
            }
            "DOMAIN-KEYWORD" => {
                if parts.len() < 3 {
                    bail!("DOMAIN-KEYWORD rule requires 3 fields: '{line}'");
                }
                Ok(Self {
                    kind: RuleKind::DomainKeyword(parts[1].to_ascii_lowercase()),
                    action: RuleAction::parse(parts[2]),
                })
            }
            "IP-CIDR" | "IP-CIDR6" => {
                if parts.len() < 3 {
                    bail!("{rule_type} rule requires 3 fields: '{line}'");
                }
                let net: IpNet = parts[1]
                    .parse()
                    .map_err(|e| anyhow::anyhow!("invalid CIDR '{}': {e}", parts[1]))?;
                let no_resolve = parts
                    .get(3..)
                    .map(|rest| rest.iter().any(|p| p.eq_ignore_ascii_case("no-resolve")))
                    .unwrap_or(false);
                Ok(Self {
                    kind: RuleKind::IpCidr { net, no_resolve },
                    action: RuleAction::parse(parts[2]),
                })
            }
            "GEOIP" => {
                if parts.len() < 3 {
                    bail!("GEOIP rule requires 3 fields: '{line}'");
                }
                let no_resolve = parts
                    .get(3..)
                    .map(|rest| rest.iter().any(|p| p.eq_ignore_ascii_case("no-resolve")))
                    .unwrap_or(false);
                Ok(Self {
                    kind: RuleKind::GeoIp {
                        code: parts[1].to_ascii_uppercase(),
                        no_resolve,
                    },
                    action: RuleAction::parse(parts[2]),
                })
            }
            "GEOSITE" => {
                if parts.len() < 3 {
                    bail!("GEOSITE rule requires 3 fields: '{line}'");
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
}
