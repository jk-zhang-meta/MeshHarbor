//! Subscription & CompiledProfile model + optional Clash YAML / Shadowrocket URI parser.
//!
//! `CompiledProfile` JSON loading is ALWAYS available (zero `serde_yaml` needed on
//! flash-constrained OpenWrt routers). Clash/Mihomo YAML and Shadowrocket/V2RayN URI
//! parsing is enabled via `--features subscriptions`.

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

#[cfg(feature = "subscriptions")]
use std::collections::{HashMap, HashSet};
#[cfg(feature = "subscriptions")]
use url::Url;

pub const COMPILED_PROFILE_VERSION: u32 = 1;
pub const MESHHARBOR_EXIT_GROUP: &str = "MeshHarbor Exit";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledProfile {
    pub version: u32,
    pub outbounds: Vec<OutboundConfig>,
    pub groups: Vec<PolicyGroupConfig>,
    pub rules: Vec<String>,
}

impl Default for CompiledProfile {
    fn default() -> Self {
        Self {
            version: COMPILED_PROFILE_VERSION,
            outbounds: Vec::new(),
            groups: vec![PolicyGroupConfig {
                name: "Proxy".to_string(),
                kind: PolicyGroupKind::Select,
                proxies: vec![MESHHARBOR_EXIT_GROUP.to_string(), "DIRECT".to_string()],
                url: None,
                interval_secs: 300,
                tolerance_ms: 150,
            }],
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyGroupKind {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyGroupConfig {
    pub name: String,
    pub kind: PolicyGroupKind,
    pub proxies: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default = "default_interval_secs")]
    pub interval_secs: u64,
    #[serde(default = "default_tolerance_ms")]
    pub tolerance_ms: u32,
}

fn default_interval_secs() -> u64 {
    300
}

fn default_tolerance_ms() -> u32 {
    150
}

fn default_true() -> bool {
    true
}

fn default_mhvf_port() -> u16 {
    crate::flow_proto::DEFAULT_MHVF_PORT
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealityConfig {
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
    pub server_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundConfig {
    pub name: String,
    #[serde(flatten)]
    pub protocol: OutboundProtocol,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum OutboundProtocol {
    /// Flow-native MeshHarbor Exit (`MHVF1` over Mesh WG overlay + optional 2-hop Entry transit
    /// + native L3 fallback for non-Fake-IP traffic).
    MeshFlowExit {
        exit_node_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        overlay_ip: Option<String>,
        #[serde(default = "default_mhvf_port")]
        flow_port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user_token_hex: Option<String>,
        #[serde(default)]
        cred_rev: u64,
        #[serde(default)]
        supports_ipv6: bool,
        #[serde(default)]
        prefer_flow_mode: bool,
    },
    Shadowsocks {
        server: String,
        port: u16,
        cipher: String,
        password: String,
        #[serde(default = "default_true")]
        udp: bool,
    },
    Trojan {
        server: String,
        port: u16,
        password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        network: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_host: Option<String>,
        #[serde(default = "default_true")]
        udp: bool,
    },
    Vless {
        server: String,
        port: u16,
        uuid: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flow: Option<String>,
        #[serde(default)]
        tls: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        network: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reality: Option<RealityConfig>,
        #[serde(default = "default_true")]
        udp: bool,
    },
    Hysteria2 {
        server: String,
        port: u16,
        password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs_password: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        up_mbps: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        down_mbps: Option<u32>,
        #[serde(default)]
        alpn: Vec<String>,
    },
    Wireguard {
        server: String,
        port: u16,
        private_key: String,
        peer_public_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preshared_key: Option<String>,
        local_ip: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local_ipv6: Option<String>,
        #[serde(default = "default_wg_mtu")]
        mtu: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reserved: Option<[u8; 3]>,
        #[serde(default = "default_wg_keepalive")]
        keepalive_secs: u16,
    },
    Socks5 {
        server: String,
        port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default)]
        tls: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default = "default_true")]
        udp: bool,
    },
    Http {
        server: String,
        port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default)]
        tls: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
    },
}

fn default_wg_mtu() -> u16 {
    1280
}

fn default_wg_keepalive() -> u16 {
    25
}

#[cfg_attr(not(feature = "ingress-servers"), allow(dead_code))]
pub(crate) fn decode_b64_flexible(raw: &str) -> Result<Vec<u8>> {
    let s: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    let padded = match s.len() % 4 {
        0 => s.clone(),
        2 => format!("{s}=="),
        3 => format!("{s}="),
        _ => s.clone(),
    };
    base64::engine::general_purpose::STANDARD
        .decode(&padded)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&s))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&padded))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&s))
        .map_err(|e| anyhow!("invalid base64: {e}"))
}

/// Parse a pre-compiled `CompiledProfile` JSON snapshot (always enabled) OR, when
/// `feature = "subscriptions"` is active, Clash/Mihomo YAML or Shadowrocket/V2RayN URI lists.
pub fn parse_and_compile(input: &str) -> Result<CompiledProfile> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        bail!("subscription input is empty");
    }

    // 1. Pre-compiled CompiledProfile JSON pass-through (works without `subscriptions` feature!)
    if trimmed.starts_with('{') {
        if let Ok(profile) = serde_json::from_str::<CompiledProfile>(trimmed) {
            if profile.version != COMPILED_PROFILE_VERSION {
                bail!(
                    "unsupported CompiledProfile version {} (expected {})",
                    profile.version,
                    COMPILED_PROFILE_VERSION
                );
            }
            return Ok(profile);
        }
    }

    #[cfg(feature = "subscriptions")]
    {
        let decoded_opt = maybe_decode_subscription_b64(trimmed);
        let content = decoded_opt.as_deref().unwrap_or(trimmed);

        let mut profile = if looks_like_clash_yaml(content) {
            parse_clash_yaml(content)?
        } else {
            parse_uri_list(content)?
        };

        if profile.outbounds.is_empty() && profile.groups.is_empty() && profile.rules.is_empty() {
            bail!("subscription contained no valid proxies, policy groups, or rules");
        }

        deduplicate_outbound_names(&mut profile.outbounds);
        ensure_default_groups(&mut profile);
        Ok(profile)
    }

    #[cfg(not(feature = "subscriptions"))]
    {
        bail!(
            "raw Clash YAML / URI subscription parsing requires the `subscriptions` cargo feature; pass a pre-compiled CompiledProfile JSON instead"
        )
    }
}

pub fn parse_and_compile_to_json(input: &str) -> Result<String> {
    let profile = parse_and_compile(input)?;
    serde_json::to_string(&profile).context("serialize CompiledProfile JSON")
}

#[cfg(feature = "subscriptions")]
fn looks_like_clash_yaml(text: &str) -> bool {
    let has_uri = text.lines().any(|l| {
        let t = l.trim();
        t.starts_with("ss://")
            || t.starts_with("trojan://")
            || t.starts_with("vless://")
            || t.starts_with("hysteria2://")
            || t.starts_with("hy2://")
            || t.starts_with("wg://")
            || t.starts_with("wireguard://")
            || t.starts_with("socks5://")
            || t.starts_with("socks://")
            || t.starts_with("http://")
            || t.starts_with("https://")
    });
    if has_uri && !text.contains("\nproxies:") && !text.starts_with("proxies:") {
        return false;
    }
    text.lines().any(|l| {
        let t = l.trim_start();
        t.starts_with("proxies:")
            || t.starts_with("proxy-groups:")
            || t.starts_with("rules:")
    })
}

#[cfg(feature = "subscriptions")]
fn maybe_decode_subscription_b64(input: &str) -> Option<String> {
    if looks_like_clash_yaml(input) || input.contains("://") {
        return None;
    }
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 8 {
        return None;
    }
    let bytes = decode_b64_flexible(&compact).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    if decoded.contains("://") || looks_like_clash_yaml(&decoded) {
        Some(decoded)
    } else {
        None
    }
}

#[cfg(feature = "subscriptions")]
fn parse_clash_yaml(yaml_str: &str) -> Result<CompiledProfile> {
    let root: serde_yaml::Value =
        serde_yaml::from_str(yaml_str).context("parse Clash/Mihomo YAML")?;
    let map = root
        .as_mapping()
        .ok_or_else(|| anyhow!("Clash YAML root must be a mapping"))?;

    let mut outbounds = Vec::new();
    if let Some(proxies) = map
        .get(serde_yaml::Value::String("proxies".into()))
        .and_then(|v| v.as_sequence())
    {
        for entry in proxies {
            match parse_clash_proxy(entry) {
                Ok(ob) => outbounds.push(ob),
                Err(e) => tracing::debug!(%e, "skipping unsupported/invalid Clash proxy entry"),
            }
        }
    }

    let mut groups = Vec::new();
    if let Some(pgs) = map
        .get(serde_yaml::Value::String("proxy-groups".into()))
        .and_then(|v| v.as_sequence())
    {
        for entry in pgs {
            if let Ok(g) = parse_clash_group(entry) {
                groups.push(g);
            }
        }
    }

    let mut rules = Vec::new();
    if let Some(rs) = map
        .get(serde_yaml::Value::String("rules".into()))
        .and_then(|v| v.as_sequence())
    {
        for item in rs {
            if let Some(s) = item.as_str() {
                let t = s.trim();
                if !t.is_empty() {
                    rules.push(t.to_string());
                }
            }
        }
    }

    Ok(CompiledProfile {
        version: COMPILED_PROFILE_VERSION,
        outbounds,
        groups,
        rules,
    })
}

#[cfg(feature = "subscriptions")]
fn yaml_str(m: &serde_yaml::Mapping, key: &str) -> Option<String> {
    m.get(serde_yaml::Value::String(key.into())).and_then(|v| {
        if let Some(s) = v.as_str() {
            Some(s.to_string())
        } else if let Some(n) = v.as_i64() {
            Some(n.to_string())
        } else if let Some(n) = v.as_u64() {
            Some(n.to_string())
        } else {
            None
        }
    })
}

#[cfg(feature = "subscriptions")]
fn yaml_u16(m: &serde_yaml::Mapping, key: &str) -> Option<u16> {
    m.get(serde_yaml::Value::String(key.into())).and_then(|v| {
        v.as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
    })
}

#[cfg(feature = "subscriptions")]
fn yaml_u32(m: &serde_yaml::Mapping, key: &str) -> Option<u32> {
    m.get(serde_yaml::Value::String(key.into())).and_then(|v| {
        v.as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .or_else(|| {
                v.as_str().and_then(|s| {
                    s.split_whitespace()
                        .next()
                        .and_then(|num| num.parse::<u32>().ok())
                })
            })
    })
}

#[cfg(feature = "subscriptions")]
fn yaml_bool(m: &serde_yaml::Mapping, key: &str, default: bool) -> bool {
    m.get(serde_yaml::Value::String(key.into()))
        .and_then(|v| {
            v.as_bool().or_else(|| {
                v.as_str()
                    .map(|s| s.eq_ignore_ascii_case("true") || s == "1")
            })
        })
        .unwrap_or(default)
}

#[cfg(feature = "subscriptions")]
fn yaml_str_list(m: &serde_yaml::Mapping, key: &str) -> Vec<String> {
    m.get(serde_yaml::Value::String(key.into()))
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(feature = "subscriptions")]
fn parse_ws_opts(m: &serde_yaml::Mapping) -> (Option<String>, Option<String>) {
    let ws = match m
        .get(serde_yaml::Value::String("ws-opts".into()))
        .and_then(|v| v.as_mapping())
    {
        Some(w) => w,
        None => return (None, None),
    };
    let path = yaml_str(ws, "path");
    let host = ws
        .get(serde_yaml::Value::String("headers".into()))
        .and_then(|v| v.as_mapping())
        .and_then(|h| yaml_str(h, "Host").or_else(|| yaml_str(h, "host")));
    (path, host)
}

#[cfg(feature = "subscriptions")]
fn parse_clash_proxy(entry: &serde_yaml::Value) -> Result<OutboundConfig> {
    let m = entry
        .as_mapping()
        .ok_or_else(|| anyhow!("proxy entry must be mapping"))?;
    let name = yaml_str(m, "name").ok_or_else(|| anyhow!("proxy missing name"))?;
    let kind = yaml_str(m, "type")
        .ok_or_else(|| anyhow!("proxy '{name}' missing type"))?
        .to_ascii_lowercase();
    let server = yaml_str(m, "server").ok_or_else(|| anyhow!("proxy '{name}' missing server"))?;
    let port = yaml_u16(m, "port").ok_or_else(|| anyhow!("proxy '{name}' missing port"))?;
    if port == 0 {
        bail!("proxy '{name}' has port 0");
    }

    let protocol = match kind.as_str() {
        "ss" | "shadowsocks" => OutboundProtocol::Shadowsocks {
            server,
            port,
            cipher: yaml_str(m, "cipher").ok_or_else(|| anyhow!("ss '{name}' missing cipher"))?,
            password: yaml_str(m, "password")
                .ok_or_else(|| anyhow!("ss '{name}' missing password"))?,
            udp: yaml_bool(m, "udp", true),
        },
        "trojan" => {
            let (ws_path, ws_host) = parse_ws_opts(m);
            OutboundProtocol::Trojan {
                server,
                port,
                password: yaml_str(m, "password")
                    .ok_or_else(|| anyhow!("trojan '{name}' missing password"))?,
                sni: yaml_str(m, "sni").or_else(|| yaml_str(m, "servername")),
                skip_cert_verify: yaml_bool(m, "skip-cert-verify", false),
                alpn: yaml_str_list(m, "alpn"),
                network: yaml_str(m, "network").unwrap_or_else(|| "tcp".to_string()),
                ws_path,
                ws_host,
                udp: yaml_bool(m, "udp", true),
            }
        }
        "vless" => {
            let (ws_path, ws_host) = parse_ws_opts(m);
            let sni = yaml_str(m, "servername").or_else(|| yaml_str(m, "sni"));
            let reality = m
                .get(serde_yaml::Value::String("reality-opts".into()))
                .and_then(|v| v.as_mapping())
                .map(|r| -> Result<RealityConfig> {
                    Ok(RealityConfig {
                        public_key: yaml_str(r, "public-key").ok_or_else(|| {
                            anyhow!("vless '{name}' reality-opts missing public-key")
                        })?,
                        short_id: yaml_str(r, "short-id").unwrap_or_default(),
                        server_name: sni
                            .clone()
                            .ok_or_else(|| anyhow!("vless '{name}' reality requires servername/sni"))?,
                        fingerprint: yaml_str(m, "client-fingerprint"),
                    })
                })
                .transpose()?;
            OutboundProtocol::Vless {
                server,
                port,
                uuid: yaml_str(m, "uuid").ok_or_else(|| anyhow!("vless '{name}' missing uuid"))?,
                flow: yaml_str(m, "flow").filter(|f| !f.is_empty()),
                tls: yaml_bool(m, "tls", reality.is_some()),
                sni,
                skip_cert_verify: yaml_bool(m, "skip-cert-verify", false),
                alpn: yaml_str_list(m, "alpn"),
                network: yaml_str(m, "network").unwrap_or_else(|| "tcp".to_string()),
                ws_path,
                ws_host,
                reality,
                udp: yaml_bool(m, "udp", true),
            }
        }
        "hysteria2" | "hy2" => OutboundProtocol::Hysteria2 {
            server,
            port,
            password: yaml_str(m, "password")
                .or_else(|| yaml_str(m, "auth"))
                .ok_or_else(|| anyhow!("hysteria2 '{name}' missing password"))?,
            sni: yaml_str(m, "sni").or_else(|| yaml_str(m, "servername")),
            skip_cert_verify: yaml_bool(m, "skip-cert-verify", false),
            obfs: yaml_str(m, "obfs").filter(|s| !s.is_empty()),
            obfs_password: yaml_str(m, "obfs-password").filter(|s| !s.is_empty()),
            up_mbps: yaml_u32(m, "up"),
            down_mbps: yaml_u32(m, "down"),
            alpn: yaml_str_list(m, "alpn"),
        },
        "wireguard" | "wg" => {
            let reserved = m
                .get(serde_yaml::Value::String("reserved".into()))
                .and_then(|v| v.as_sequence())
                .and_then(|seq| {
                    if seq.len() == 3 {
                        Some([
                            seq[0].as_u64()? as u8,
                            seq[1].as_u64()? as u8,
                            seq[2].as_u64()? as u8,
                        ])
                    } else {
                        None
                    }
                });
            OutboundProtocol::Wireguard {
                server,
                port,
                private_key: yaml_str(m, "private-key")
                    .ok_or_else(|| anyhow!("wireguard '{name}' missing private-key"))?,
                peer_public_key: yaml_str(m, "public-key")
                    .ok_or_else(|| anyhow!("wireguard '{name}' missing public-key"))?,
                preshared_key: yaml_str(m, "pre-shared-key")
                    .or_else(|| yaml_str(m, "preshared-key")),
                local_ip: yaml_str(m, "ip").unwrap_or_else(|| "10.0.0.2/32".to_string()),
                local_ipv6: yaml_str(m, "ipv6"),
                mtu: yaml_u16(m, "mtu").unwrap_or(1280),
                reserved,
                keepalive_secs: yaml_u16(m, "persistent-keepalive").unwrap_or(25),
            }
        }
        "socks5" => OutboundProtocol::Socks5 {
            server,
            port,
            username: yaml_str(m, "username").filter(|s| !s.is_empty()),
            password: yaml_str(m, "password").filter(|s| !s.is_empty()),
            tls: yaml_bool(m, "tls", false),
            sni: yaml_str(m, "sni").or_else(|| yaml_str(m, "servername")),
            skip_cert_verify: yaml_bool(m, "skip-cert-verify", false),
            udp: yaml_bool(m, "udp", true),
        },
        "http" => OutboundProtocol::Http {
            server,
            port,
            username: yaml_str(m, "username").filter(|s| !s.is_empty()),
            password: yaml_str(m, "password").filter(|s| !s.is_empty()),
            tls: yaml_bool(m, "tls", false),
            sni: yaml_str(m, "sni").or_else(|| yaml_str(m, "servername")),
            skip_cert_verify: yaml_bool(m, "skip-cert-verify", false),
        },
        other => bail!("unsupported Clash proxy type '{other}'"),
    };

    Ok(OutboundConfig { name, protocol })
}

#[cfg(feature = "subscriptions")]
fn parse_clash_group(entry: &serde_yaml::Value) -> Result<PolicyGroupConfig> {
    let m = entry
        .as_mapping()
        .ok_or_else(|| anyhow!("proxy-group entry must be mapping"))?;
    let name = yaml_str(m, "name").ok_or_else(|| anyhow!("proxy-group missing name"))?;
    let kind_str = yaml_str(m, "type")
        .unwrap_or_else(|| "select".to_string())
        .to_ascii_lowercase();
    let kind = match kind_str.as_str() {
        "select" => PolicyGroupKind::Select,
        "url-test" => PolicyGroupKind::UrlTest,
        "fallback" => PolicyGroupKind::Fallback,
        "load-balance" => PolicyGroupKind::LoadBalance,
        _ => PolicyGroupKind::Select,
    };
    let proxies = yaml_str_list(m, "proxies");
    Ok(PolicyGroupConfig {
        name,
        kind,
        proxies,
        url: yaml_str(m, "url"),
        interval_secs: yaml_u32(m, "interval").map(u64::from).unwrap_or(300),
        tolerance_ms: yaml_u16(m, "tolerance").map(u32::from).unwrap_or(150),
    })
}

#[cfg(feature = "subscriptions")]
fn parse_uri_list(text: &str) -> Result<CompiledProfile> {
    let mut outbounds = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_single_uri(line) {
            Ok(ob) => outbounds.push(ob),
            Err(e) => tracing::debug!(%e, line, "skipping unparseable subscription URI"),
        }
    }
    if outbounds.is_empty() {
        bail!("no valid proxy URIs found in subscription");
    }

    let names: Vec<String> = outbounds.iter().map(|o| o.name.clone()).collect();
    let mut proxy_members = vec!["Auto".to_string(), MESHHARBOR_EXIT_GROUP.to_string()];
    proxy_members.extend(names.iter().cloned());
    proxy_members.push("DIRECT".to_string());

    let groups = vec![
        PolicyGroupConfig {
            name: "Proxy".to_string(),
            kind: PolicyGroupKind::Select,
            proxies: proxy_members,
            url: None,
            interval_secs: 300,
            tolerance_ms: 150,
        },
        PolicyGroupConfig {
            name: "Auto".to_string(),
            kind: PolicyGroupKind::UrlTest,
            proxies: names,
            url: Some("http://www.gstatic.com/generate_204".to_string()),
            interval_secs: 300,
            tolerance_ms: 150,
        },
    ];

    Ok(CompiledProfile {
        version: COMPILED_PROFILE_VERSION,
        outbounds,
        groups,
        rules: Vec::new(),
    })
}

#[cfg(feature = "subscriptions")]
fn parse_single_uri(uri: &str) -> Result<OutboundConfig> {
    if uri.starts_with("ss://") {
        parse_ss_uri(uri)
    } else if uri.starts_with("trojan://") {
        parse_trojan_uri(uri)
    } else if uri.starts_with("vless://") {
        parse_vless_uri(uri)
    } else if uri.starts_with("hysteria2://") || uri.starts_with("hy2://") {
        parse_hysteria2_uri(uri)
    } else if uri.starts_with("wg://") || uri.starts_with("wireguard://") {
        parse_wireguard_uri(uri)
    } else if uri.starts_with("socks5://") || uri.starts_with("socks://") {
        parse_socks5_uri(uri)
    } else if uri.starts_with("http://") || uri.starts_with("https://") {
        parse_http_uri(uri)
    } else {
        bail!("unsupported proxy URI scheme")
    }
}

#[cfg(feature = "subscriptions")]
fn url_decode(s: &str) -> String {
    urlencoding::decode(s)
        .map(|c| c.into_owned())
        .unwrap_or_else(|_| s.to_string())
}

#[cfg(feature = "subscriptions")]
fn query_map(url: &Url) -> HashMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

#[cfg(feature = "subscriptions")]
fn fragment_name(url: &Url, fallback: &str) -> String {
    url.fragment()
        .map(url_decode)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

#[cfg(feature = "subscriptions")]
fn parse_ss_uri(uri: &str) -> Result<OutboundConfig> {
    let rest = uri.strip_prefix("ss://").ok_or_else(|| anyhow!("not ss://"))?;
    let (main_part, frag) = match rest.split_once('#') {
        Some((m, f)) => (m, Some(url_decode(f))),
        None => (rest, None),
    };
    let main_no_query = main_part.split('?').next().unwrap_or(main_part);

    let (method, password, server, port) =
        if let Some((userinfo, hostport)) = main_no_query.rsplit_once('@') {
            let (host, port) = split_host_port(hostport)?;
            let decoded_ui = url_decode(userinfo);
            let (cipher, pass) = if let Some((c, p)) = decoded_ui.split_once(':') {
                (c.to_string(), p.to_string())
            } else {
                let b = decode_b64_flexible(&decoded_ui).context("decode SIP002 ss userinfo")?;
                let s = String::from_utf8(b).context("ss userinfo utf8")?;
                let (c, p) = s
                    .split_once(':')
                    .ok_or_else(|| anyhow!("ss userinfo missing ':'"))?;
                (c.to_string(), p.to_string())
            };
            (cipher, pass, host, port)
        } else {
            let b = decode_b64_flexible(main_no_query).context("decode legacy ss URI")?;
            let s = String::from_utf8(b).context("legacy ss utf8")?;
            let (creds, hostport) = s
                .rsplit_once('@')
                .ok_or_else(|| anyhow!("legacy ss URI missing '@'"))?;
            let (cipher, pass) = creds
                .split_once(':')
                .ok_or_else(|| anyhow!("legacy ss creds missing ':'"))?;
            let (host, port) = split_host_port(hostport)?;
            (cipher.to_string(), pass.to_string(), host, port)
        };

    let name = frag
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("ss-{server}:{port}"));

    Ok(OutboundConfig {
        name,
        protocol: OutboundProtocol::Shadowsocks {
            server,
            port,
            cipher: method,
            password,
            udp: true,
        },
    })
}

#[cfg(feature = "subscriptions")]
fn parse_trojan_uri(uri: &str) -> Result<OutboundConfig> {
    let url = Url::parse(uri).context("parse trojan:// URI")?;
    let password = url_decode(url.username());
    if password.is_empty() {
        bail!("trojan URI missing password");
    }
    let server = host_from_url(&url)?;
    let port = url.port().unwrap_or(443);
    let q = query_map(&url);
    let name = fragment_name(&url, &format!("trojan-{server}:{port}"));
    let skip_cert_verify = matches!(
        q.get("allowInsecure")
            .or_else(|| q.get("insecure"))
            .map(String::as_str),
        Some("1" | "true" | "TRUE")
    );
    let network = q.get("type").cloned().unwrap_or_else(|| "tcp".to_string());
    let alpn = q
        .get("alpn")
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    Ok(OutboundConfig {
        name,
        protocol: OutboundProtocol::Trojan {
            server,
            port,
            password,
            sni: q.get("sni").or_else(|| q.get("peer")).cloned(),
            skip_cert_verify,
            alpn,
            network,
            ws_path: q.get("path").cloned(),
            ws_host: q.get("host").cloned(),
            udp: true,
        },
    })
}

#[cfg(feature = "subscriptions")]
fn parse_vless_uri(uri: &str) -> Result<OutboundConfig> {
    let url = Url::parse(uri).context("parse vless:// URI")?;
    let uuid = url_decode(url.username());
    if uuid.is_empty() {
        bail!("vless URI missing uuid");
    }
    let server = host_from_url(&url)?;
    let port = url.port().unwrap_or(443);
    let q = query_map(&url);
    let name = fragment_name(&url, &format!("vless-{server}:{port}"));

    let security = q
        .get("security")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "none".to_string());
    let sni = q.get("sni").or_else(|| q.get("peer")).cloned();
    let reality = if security == "reality" {
        Some(RealityConfig {
            public_key: q
                .get("pbk")
                .cloned()
                .ok_or_else(|| anyhow!("vless reality URI missing pbk"))?,
            short_id: q.get("sid").cloned().unwrap_or_default(),
            server_name: sni
                .clone()
                .ok_or_else(|| anyhow!("vless reality URI missing sni"))?,
            fingerprint: q.get("fp").cloned(),
        })
    } else {
        None
    };
    let tls = security == "tls" || security == "reality";
    let skip_cert_verify = matches!(
        q.get("allowInsecure")
            .or_else(|| q.get("insecure"))
            .map(String::as_str),
        Some("1" | "true" | "TRUE")
    );
    let alpn = q
        .get("alpn")
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    Ok(OutboundConfig {
        name,
        protocol: OutboundProtocol::Vless {
            server,
            port,
            uuid,
            flow: q.get("flow").filter(|s| !s.is_empty()).cloned(),
            tls,
            sni,
            skip_cert_verify,
            alpn,
            network: q.get("type").cloned().unwrap_or_else(|| "tcp".to_string()),
            ws_path: q.get("path").cloned(),
            ws_host: q.get("host").cloned(),
            reality,
            udp: true,
        },
    })
}

#[cfg(feature = "subscriptions")]
fn parse_hysteria2_uri(uri: &str) -> Result<OutboundConfig> {
    let normalized = if let Some(rest) = uri.strip_prefix("hy2://") {
        format!("hysteria2://{rest}")
    } else {
        uri.to_string()
    };
    let url = Url::parse(&normalized).context("parse hysteria2:// URI")?;
    let password = if let Some(pw) = url.password() {
        format!("{}:{}", url_decode(url.username()), url_decode(pw))
    } else {
        url_decode(url.username())
    };
    if password.is_empty() {
        bail!("hysteria2 URI missing auth password");
    }
    let server = host_from_url(&url)?;
    let port = url.port().unwrap_or(443);
    let q = query_map(&url);
    let name = fragment_name(&url, &format!("hy2-{server}:{port}"));
    let skip_cert_verify = matches!(
        q.get("insecure")
            .or_else(|| q.get("allowInsecure"))
            .map(String::as_str),
        Some("1" | "true" | "TRUE")
    );

    Ok(OutboundConfig {
        name,
        protocol: OutboundProtocol::Hysteria2 {
            server,
            port,
            password,
            sni: q.get("sni").cloned(),
            skip_cert_verify,
            obfs: q
                .get("obfs")
                .filter(|s| !s.is_empty() && *s != "none")
                .cloned(),
            obfs_password: q.get("obfs-password").filter(|s| !s.is_empty()).cloned(),
            up_mbps: q.get("upmbps").and_then(|s| s.parse().ok()),
            down_mbps: q.get("downmbps").and_then(|s| s.parse().ok()),
            alpn: q
                .get("alpn")
                .map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
        },
    })
}

#[cfg(feature = "subscriptions")]
fn parse_wireguard_uri(uri: &str) -> Result<OutboundConfig> {
    let normalized = if let Some(rest) = uri.strip_prefix("wg://") {
        format!("wireguard://{rest}")
    } else {
        uri.to_string()
    };
    let url = Url::parse(&normalized).context("parse wireguard:// URI")?;
    let private_key = url_decode(url.username());
    let server = host_from_url(&url)?;
    let port = url.port().unwrap_or(51820);
    let q = query_map(&url);
    let peer_public_key = q
        .get("publicKey")
        .or_else(|| q.get("publickey"))
        .or_else(|| q.get("public-key"))
        .cloned()
        .ok_or_else(|| anyhow!("wireguard URI missing publicKey"))?;
    let private_key = if private_key.is_empty() {
        q.get("privateKey")
            .or_else(|| q.get("private-key"))
            .cloned()
            .ok_or_else(|| anyhow!("wireguard URI missing privateKey"))?
    } else {
        private_key
    };
    let address = q
        .get("address")
        .or_else(|| q.get("ip"))
        .cloned()
        .unwrap_or_else(|| "10.0.0.2/32".to_string());
    let mut local_ip = "10.0.0.2/32".to_string();
    let mut local_ipv6 = None;
    for part in address.split(',') {
        let p = part.trim();
        if p.contains(':') {
            local_ipv6 = Some(p.to_string());
        } else if !p.is_empty() {
            local_ip = p.to_string();
        }
    }
    let reserved = q.get("reserved").and_then(|r| {
        let nums: Vec<u8> = r.split(',').filter_map(|x| x.trim().parse().ok()).collect();
        if nums.len() == 3 {
            Some([nums[0], nums[1], nums[2]])
        } else {
            None
        }
    });
    let name = fragment_name(&url, &format!("wg-{server}:{port}"));

    Ok(OutboundConfig {
        name,
        protocol: OutboundProtocol::Wireguard {
            server,
            port,
            private_key,
            peer_public_key,
            preshared_key: q
                .get("presharedKey")
                .or_else(|| q.get("psk"))
                .filter(|s| !s.is_empty())
                .cloned(),
            local_ip,
            local_ipv6,
            mtu: q.get("mtu").and_then(|s| s.parse().ok()).unwrap_or(1280),
            reserved,
            keepalive_secs: q
                .get("keepalive")
                .and_then(|s| s.parse().ok())
                .unwrap_or(25),
        },
    })
}

#[cfg(feature = "subscriptions")]
fn parse_socks5_uri(uri: &str) -> Result<OutboundConfig> {
    let normalized = if let Some(rest) = uri.strip_prefix("socks://") {
        format!("socks5://{rest}")
    } else {
        uri.to_string()
    };
    let url = Url::parse(&normalized).context("parse socks5:// URI")?;
    let server = host_from_url(&url)?;
    let port = url.port().unwrap_or(1080);
    let q = query_map(&url);
    let (username, password) = extract_user_pass(&url);
    let name = fragment_name(&url, &format!("socks5-{server}:{port}"));

    Ok(OutboundConfig {
        name,
        protocol: OutboundProtocol::Socks5 {
            server,
            port,
            username,
            password,
            tls: q.get("tls").is_some_and(|v| v == "1" || v == "true"),
            sni: q.get("sni").cloned(),
            skip_cert_verify: q
                .get("allowInsecure")
                .is_some_and(|v| v == "1" || v == "true"),
            udp: true,
        },
    })
}

#[cfg(feature = "subscriptions")]
fn parse_http_uri(uri: &str) -> Result<OutboundConfig> {
    let url = Url::parse(uri).context("parse http(s):// URI")?;
    let tls = url.scheme() == "https";
    let server = host_from_url(&url)?;
    let port = url.port().unwrap_or(if tls { 443 } else { 8080 });
    let q = query_map(&url);
    let (username, password) = extract_user_pass(&url);
    let name = fragment_name(&url, &format!("http-{server}:{port}"));

    Ok(OutboundConfig {
        name,
        protocol: OutboundProtocol::Http {
            server,
            port,
            username,
            password,
            tls,
            sni: q.get("sni").cloned(),
            skip_cert_verify: q
                .get("allowInsecure")
                .is_some_and(|v| v == "1" || v == "true"),
        },
    })
}

#[cfg(feature = "subscriptions")]
fn extract_user_pass(url: &Url) -> (Option<String>, Option<String>) {
    let user = url_decode(url.username());
    let pass = url.password().map(url_decode);
    if !user.is_empty() && pass.is_none() {
        if let Ok(bytes) = decode_b64_flexible(&user) {
            if let Ok(s) = String::from_utf8(bytes) {
                if let Some((u, p)) = s.split_once(':') {
                    return (Some(u.to_string()), Some(p.to_string()));
                }
            }
        }
    }
    (if user.is_empty() { None } else { Some(user) }, pass)
}

#[cfg(feature = "subscriptions")]
fn host_from_url(url: &Url) -> Result<String> {
    let h = url
        .host_str()
        .ok_or_else(|| anyhow!("URI missing host"))?
        .trim_start_matches('[')
        .trim_end_matches(']');
    if h.is_empty() {
        bail!("URI has empty host");
    }
    Ok(h.to_string())
}

#[cfg(feature = "subscriptions")]
fn split_host_port(hp: &str) -> Result<(String, u16)> {
    let s = hp.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| anyhow!("invalid IPv6 host:port '{hp}'"))?;
        let port: u16 = port_part.parse().context("invalid port")?;
        return Ok((host.to_string(), port));
    }
    let (host, port_part) = s
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("missing port in '{hp}'"))?;
    let port: u16 = port_part.parse().context("invalid port")?;
    Ok((host.to_string(), port))
}

#[cfg(feature = "subscriptions")]
fn deduplicate_outbound_names(outbounds: &mut [OutboundConfig]) {
    let mut seen: HashSet<String> = HashSet::new();
    for ob in outbounds.iter_mut() {
        if seen.insert(ob.name.clone()) {
            continue;
        }
        let base = ob.name.clone();
        let mut idx = 2usize;
        loop {
            let candidate = format!("{base} #{idx}");
            if seen.insert(candidate.clone()) {
                ob.name = candidate;
                break;
            }
            idx += 1;
        }
    }
}

#[cfg(feature = "subscriptions")]
fn ensure_default_groups(profile: &mut CompiledProfile) {
    if profile.groups.is_empty() {
        let mut members = vec![MESHHARBOR_EXIT_GROUP.to_string()];
        members.extend(profile.outbounds.iter().map(|o| o.name.clone()));
        members.push("DIRECT".to_string());
        profile.groups.push(PolicyGroupConfig {
            name: "Proxy".to_string(),
            kind: PolicyGroupKind::Select,
            proxies: members,
            url: None,
            interval_secs: 300,
            tolerance_ms: 150,
        });
    }
}

#[cfg(all(test, feature = "subscriptions"))]
mod tests {
    use super::*;

    #[test]
    fn parses_clash_yaml_and_base64_yaml() {
        let yaml = r#"
proxies:
  - name: "HK-SS2022"
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: 2022-blake3-aes-256-gcm
    password: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    udp: true
  - name: "JP-Trojan"
    type: trojan
    server: jp.example.com
    port: 443
    password: secret
    sni: jp.example.com
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: cdn.example.com
  - name: "US-Reality"
    type: vless
    server: 5.6.7.8
    port: 443
    uuid: 123e4567-e89b-12d3-a456-426614174000
    tls: true
    servername: www.microsoft.com
    reality-opts:
      public-key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
      short-id: "0123456789abcdef"
  - name: "SG-Hy2"
    type: hysteria2
    server: sg.example.com
    port: 8443
    password: hy2-password
    obfs: salamander
    obfs-password: obfs-secret
    sni: sg.example.com
  - name: "WARP-WG"
    type: wireguard
    server: 162.159.192.1
    port: 2408
    private-key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    public-key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
    ip: 172.16.0.2/32
    reserved: [1, 2, 3]
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - Auto
      - HK-SS2022
      - JP-Trojan
  - name: Auto
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 120
    proxies:
      - HK-SS2022
      - SG-Hy2
rules:
  - DOMAIN-SUFFIX,openai.com,Proxy
  - GEOIP,CN,DIRECT
  - MATCH,Proxy
"#;
        let profile = parse_and_compile(yaml).unwrap();
        assert_eq!(profile.version, COMPILED_PROFILE_VERSION);
        assert_eq!(profile.outbounds.len(), 5);
        assert_eq!(profile.groups.len(), 2);
        assert_eq!(profile.rules.len(), 3);

        let b64_yaml = base64::engine::general_purpose::STANDARD.encode(yaml);
        let profile2 = parse_and_compile(&b64_yaml).unwrap();
        assert_eq!(profile2.outbounds.len(), 5);

        let json = parse_and_compile_to_json(&b64_yaml).unwrap();
        let profile3 = parse_and_compile(&json).unwrap();
        assert_eq!(profile3.outbounds.len(), 5);
    }

    #[test]
    fn parses_shadowrocket_base64_uri_list() {
        let ss_user = base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:my-pass");
        let list = format!(
            "ss://{ss_user}@1.1.1.2:8388#HK%20Node\n\
             trojan://trpass@trojan.example.com:443?sni=trojan.example.com#JP%20Trojan\n\
             vless://123e4567-e89b-12d3-a456-426614174000@vless.example.com:443?security=reality&sni=www.apple.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd#US%20Reality\n\
             hy2://hy2pass@hy2.example.com:443?sni=hy2.example.com&obfs=salamander&obfs-password=skey#SG%20Hy2\n\
             wg://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D@162.159.192.1:2408?publicKey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB%3D&address=172.16.0.2/32&reserved=4,5,6#WARP\n\
             socks5://user:pass@127.0.0.1:1080#LocalSocks\n\
             http://u:p@127.0.0.1:8080#LocalHttp\n"
        );
        let encoded = base64::engine::general_purpose::STANDARD.encode(&list);
        let profile = parse_and_compile(&encoded).unwrap();
        assert_eq!(profile.outbounds.len(), 7);
    }
}
