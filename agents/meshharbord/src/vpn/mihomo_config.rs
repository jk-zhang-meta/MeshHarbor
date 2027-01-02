// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Pure, deterministic ClashMeta / custom Mihomo (`Edition: itachi-tls-fallback`)
//! YAML configuration renderer for `meshharbord`.
//!
//! Zero `serde_yaml` dependency: emits clean, valid YAML directly from structured
//! Rust types + optional `serde_json::Value` blocks (`rule-providers`, `tls-fallback`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use meshharbor_vpn_core::templates::{
    CANONICAL_BUSINESS_GROUPS, DEFAULT_PROBE_URL, GROUP_ADBLOCK, GROUP_AUTO_SELECT, GROUP_DOMESTIC,
    GROUP_FAILOVER, GROUP_FINAL, GROUP_LOAD_BALANCE, GROUP_NODE_SELECT, NONE_TEMPLATE_ID,
    VpnTemplatePayload, business_group_order_index, compare_node_names,
    fixed_bottom_group_order_index, infer_exit_city_name, normalize_group_name,
    resolve_exit_region_group, sort_select_candidates,
};
use meshharbor_vpn_core::topology::{CANONICAL_REGION_ORDER, VpnTopologySnapshot};

use super::mihomo_core::{DEFAULT_GEOIP_URL, DEFAULT_GEOSITE_URL};
use super::profile_overrides::{OverrideProxyGroup, ParsedProfileOverride};
use super::runtime_settings::{
    AdvancedVpnSettings, DEFAULT_DNS_ENHANCED_MODE, DEFAULT_LOG_LEVEL, DEFAULT_TCP_CONCURRENT,
    DEFAULT_TUN_MTU, DEFAULT_TUN_STRICT_ROUTE, DEFAULT_UNIFIED_DELAY, MAX_TUN_MTU, MIN_TUN_MTU,
};
use super::subscriptions::{
    NormalizedProxyNode, NormalizedProxyProtocol, ResolvedSubscriptionProfile,
};

/// Fixed direct group name retained for legacy callers (not emitted in XBoard proxy-groups).
#[allow(dead_code)]
pub const GROUP_GLOBAL_DIRECT: &str = "🎯 全球直连";

/// Default transparent proxy ports used when `gateway_mode == "router_mix"`.
pub const DEFAULT_REDIR_PORT: u16 = 7892;
pub const DEFAULT_TPROXY_PORT: u16 = 7893;
/// Mihomo TCP keep-alive idle seconds (proactively reclaims dead NAT flows).
pub const DEFAULT_KEEP_ALIVE_IDLE_SECS: u32 = 30;
/// Mihomo TCP keep-alive probe interval seconds.
pub const DEFAULT_KEEP_ALIVE_INTERVAL_SECS: u32 = 15;
/// Mihomo TUN UDP NAT session timeout seconds (prevents dropped game/QUIC/VoIP UDP flows).
pub const DEFAULT_TUN_UDP_TIMEOUT_SECS: u32 = 300;
/// Lowered TUN MTU when Game Boost is enabled to avoid outer encapsulation fragmentation.
pub const GAME_BOOST_TUN_MTU: u32 = 1360;
/// Default RFC1918 + HarborFabric/CGNAT private UDP sniffer exemptions emitted whenever Game Boost
/// is active (including process-only Game Boost with zero custom CIDRs — P1-R6-08).
pub const DEFAULT_GAME_BOOST_SNIFFER_SKIP_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "100.64.0.0/10",
    "172.16.0.0/12",
    "192.168.0.0/16",
];
/// Reserved daemon-internal hidden loopback SOCKS5-UDP outbound name for Pure-Rust Game Accelerator.
/// MUST NEVER appear in user-facing `proxy-groups`, `rendered_outbounds`, `proxy_names`, or UI lists.
pub const HIDDEN_GAME_ACCEL_OUTBOUND: &str = "__mh_game_accel__";

/// Return `true` if `name` matches a reserved daemon-internal hidden outbound (`__mh_game_accel__`).
pub fn is_hidden_internal_outbound(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case(HIDDEN_GAME_ACCEL_OUTBOUND)
}

/// Immutable snapshot of the live ephemeral loopback SOCKS5-UDP adapter owned by [`GameAccelRuntime`].
///
/// Redacts ephemeral credentials in [`std::fmt::Debug`] so secrets never leak to daemon logs.
#[derive(Clone, PartialEq, Eq)]
pub struct GameBoostLoopbackAdapter {
    /// Bound loopback SOCKS5 TCP control port (`socks5_tcp_addr.port()`, NEVER `local_udp_addr`!).
    pub socks5_port: u16,
    pub username: String,
    pub password: String,
    pub adapter_gen: u64,
}

impl std::fmt::Debug for GameBoostLoopbackAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GameBoostLoopbackAdapter")
            .field("socks5_port", &self.socks5_port)
            .field("username", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("adapter_gen", &self.adapter_gen)
            .finish()
    }
}

impl GameBoostLoopbackAdapter {
    /// Return a copy with ephemeral credentials replaced by `"[REDACTED]"` for preview APIs.
    pub fn redacted_for_preview(&self) -> Self {
        Self {
            socks5_port: self.socks5_port,
            username: "[REDACTED]".to_string(),
            password: "[REDACTED]".to_string(),
            adapter_gen: self.adapter_gen,
        }
    }
}

/// Optional Game Boost Mihomo renderer tuning & live runtime coexistence snapshot (applied cleanly
/// without breaking existing `MihomoConfigInput` call sites or persisting ephemeral secrets on disk).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GameBoostMihomoTuning {
    pub enabled: bool,
    pub cidrs: Vec<String>,
    /// Validated game process selectors (preset + custom). Empty with empty `cidrs` emits NO game rules.
    pub processes: Vec<String>,
    /// Validated active preset game domains that MUST resolve to real public IPs via encrypted
    /// DoH in `GameOnly` mode (bypassing upstream LAN/router Fake-IP `198.18.0.0/15`).
    pub game_domains: Vec<String>,
    /// Bulk CDN bypass domains -> `DIRECT` emitted BEFORE game UDP/TCP rules.
    pub bulk_cdn_domains: Vec<String>,
    /// Resolved pinned Exit proxy or group name for game TCP auth/lobby/matchmaking (and UDP fallback
    /// when `loopback_adapter` is unavailable).
    pub pinned_tcp_target: Option<String>,
    /// When `true`, `pinned_tcp_target` MUST resolve inside compiled Mihomo targets (fail-closed in
    /// preflight; NEVER silently substitute the daily selector!).
    pub strict_pinned_target: bool,
    /// Running pure-Rust `GameAccelRuntime` loopback SOCKS5-UDP adapter snapshot.
    pub loopback_adapter: Option<GameBoostLoopbackAdapter>,
    /// When `true`, compile minimal `GameOnly` Mihomo TUN config (Daily VPN OFF + Game Boost ON).
    pub game_only_mode: bool,
}

impl GameBoostMihomoTuning {
    pub fn from_config(cfg: &meshharbor_node_core::vpn_policy::GameBoostConfig) -> Self {
        let (processes, cidrs) = super::game_boost::collect_game_boost_selectors(cfg);
        let game_domains = super::game_boost::collect_game_boost_domains(cfg);
        let bulk_cdn_domains = if cfg.enabled {
            super::game_boost::COEXIST_BULK_CDN_BYPASS_DOMAINS
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else {
            Vec::new()
        };
        Self {
            enabled: cfg.enabled,
            cidrs,
            processes,
            game_domains,
            bulk_cdn_domains,
            pinned_tcp_target: cfg.enabled.then(|| cfg.effective_target()),
            strict_pinned_target: false,
            loopback_adapter: None,
            game_only_mode: false,
        }
    }

    /// Build a live compiler snapshot from validated `GameBoostConfig`, resolved pinned TCP target,
    /// optional live loopback SOCKS5-UDP adapter, and `game_only_mode` flag.
    pub fn from_runtime(
        cfg: &meshharbor_node_core::vpn_policy::GameBoostConfig,
        pinned_tcp_target: Option<String>,
        strict_pinned_target: bool,
        loopback_adapter: Option<GameBoostLoopbackAdapter>,
        game_only_mode: bool,
    ) -> Self {
        let (processes, cidrs) = super::game_boost::collect_game_boost_selectors(cfg);
        let game_domains = super::game_boost::collect_game_boost_domains(cfg);
        let bulk_cdn_domains = if cfg.enabled {
            super::game_boost::COEXIST_BULK_CDN_BYPASS_DOMAINS
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else {
            Vec::new()
        };
        Self {
            enabled: cfg.enabled,
            cidrs,
            processes,
            game_domains,
            bulk_cdn_domains,
            pinned_tcp_target,
            strict_pinned_target,
            loopback_adapter: loopback_adapter.filter(|a| a.socks5_port > 0),
            game_only_mode,
        }
    }

    pub fn has_selectors(&self) -> bool {
        !self.processes.is_empty() || !self.cidrs.is_empty()
    }

    pub fn redacted_for_preview(&self) -> Self {
        let mut copy = self.clone();
        if let Some(ref mut a) = copy.loopback_adapter {
            *a = a.redacted_for_preview();
        }
        copy
    }
}

/// Select `geodata-loader` profile: `memconservative` on OpenWrt/router builds
/// (saving 30–50 MiB RAM on constrained routers) vs `standard` on desktop.
pub const fn geodata_loader_for_profile(is_router_profile: bool) -> &'static str {
    if is_router_profile {
        "memconservative"
    } else {
        "standard"
    }
}

const DEFAULT_TEST_URL: &str = DEFAULT_PROBE_URL;
const GROUP_SHARED_AUTH: &str = "🔐 共享认证";

/// Exact 50 pinned `rule-providers` mirrored verbatim from XBoard `custom.clashmeta.smart.yaml`.
const DEFAULT_XBOARD_RULE_PROVIDERS: &[(&str, &str, &str, &str, u64, &str)] = &[
    ("rs-google", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/google.yaml", 86400, "./ruleset/maintained/google.yaml"),
    ("rs-microsoft", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/microsoft.yaml", 86400, "./ruleset/maintained/microsoft.yaml"),
    ("rs-github-affinity", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/github.yaml", 86400, "./ruleset/maintained/github-affinity.yaml"),
    ("rs-discord", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/discord.yaml", 86400, "./ruleset/maintained/discord.yaml"),
    ("rs-whatsapp", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/whatsapp.yaml", 86400, "./ruleset/maintained/whatsapp.yaml"),
    ("rs-reddit", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/reddit.yaml", 86400, "./ruleset/maintained/reddit.yaml"),
    ("rs-twitch", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/twitch.yaml", 86400, "./ruleset/maintained/twitch.yaml"),
    ("rs-notion", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/notion.yaml", 86400, "./ruleset/maintained/notion.yaml"),
    ("rs-zoom", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/zoom.yaml", 86400, "./ruleset/maintained/zoom.yaml"),
    ("rs-cursor", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/cursor.yaml", 86400, "./ruleset/maintained/cursor.yaml"),
    ("rs-openai", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/openai.yaml", 86400, "./ruleset/maintained/openai.yaml"),
    ("rs-anthropic", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/anthropic.yaml", 86400, "./ruleset/maintained/anthropic.yaml"),
    ("rs-xai", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/xai.yaml", 86400, "./ruleset/maintained/xai.yaml"),
    ("rs-perplexity", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/perplexity.yaml", 86400, "./ruleset/maintained/perplexity.yaml"),
    ("rs-steam-cn", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/steam@cn.yaml", 86400, "./ruleset/maintained/steam-cn.yaml"),
    ("rs-cn", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/cn.yaml", 86400, "./ruleset/maintained/cn.yaml"),
    ("reject", "domain", "yaml", "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@6e1dd2b65afd34dc2bd3efbfcff9e4bd3f0c7d06/reject.txt", 86400, "./ruleset/loyalsoldier/reject.txt"),
    ("proxy", "domain", "yaml", "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@6e1dd2b65afd34dc2bd3efbfcff9e4bd3f0c7d06/proxy.txt", 86400, "./ruleset/loyalsoldier/proxy.txt"),
    ("direct", "domain", "yaml", "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@6e1dd2b65afd34dc2bd3efbfcff9e4bd3f0c7d06/direct.txt", 86400, "./ruleset/loyalsoldier/direct.txt"),
    ("private", "domain", "yaml", "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@6e1dd2b65afd34dc2bd3efbfcff9e4bd3f0c7d06/private.txt", 86400, "./ruleset/loyalsoldier/private.txt"),
    ("gfw", "domain", "yaml", "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@6e1dd2b65afd34dc2bd3efbfcff9e4bd3f0c7d06/gfw.txt", 86400, "./ruleset/loyalsoldier/gfw.txt"),
    ("telegramcidr", "ipcidr", "yaml", "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@6e1dd2b65afd34dc2bd3efbfcff9e4bd3f0c7d06/telegramcidr.txt", 86400, "./ruleset/loyalsoldier/telegramcidr.txt"),
    ("cncidr", "ipcidr", "yaml", "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@6e1dd2b65afd34dc2bd3efbfcff9e4bd3f0c7d06/cncidr.txt", 86400, "./ruleset/loyalsoldier/cncidr.txt"),
    ("lancidr", "ipcidr", "yaml", "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@6e1dd2b65afd34dc2bd3efbfcff9e4bd3f0c7d06/lancidr.txt", 86400, "./ruleset/loyalsoldier/lancidr.txt"),
    ("rs-affinity-telegram", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/telegram.yaml", 86400, "./ruleset/affinity/telegram.yaml"),
    ("rs-affinity-apple", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/apple.yaml", 86400, "./ruleset/affinity/apple.yaml"),
    ("rs-affinity-icloud", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/icloud.yaml", 86400, "./ruleset/affinity/icloud.yaml"),
    ("rs-affinity-steam", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/steam.yaml", 86400, "./ruleset/affinity/steam.yaml"),
    ("rs-affinity-twitter", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/twitter.yaml", 86400, "./ruleset/affinity/twitter.yaml"),
    ("rs-affinity-instagram", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/instagram.yaml", 86400, "./ruleset/affinity/instagram.yaml"),
    ("rs-affinity-facebook", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/facebook.yaml", 86400, "./ruleset/affinity/facebook.yaml"),
    ("rs-affinity-bilibili", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/bilibili.yaml", 86400, "./ruleset/affinity/bilibili.yaml"),
    ("rs-gemini", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/google-gemini.yaml", 86400, "./ruleset/maintained/gemini.yaml"),
    ("rs-netflix", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/netflix.yaml", 86400, "./ruleset/maintained/netflix.yaml"),
    ("rs-disney", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/disney.yaml", 86400, "./ruleset/maintained/disney.yaml"),
    ("rs-hbo", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/hbo.yaml", 86400, "./ruleset/maintained/hbo.yaml"),
    ("rs-primevideo", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/primevideo.yaml", 86400, "./ruleset/maintained/primevideo.yaml"),
    ("rs-youtube", "classical", "yaml", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@7dd06b44f5093dd5404e1e5f3bca5452d97146ef/rule/Clash/YouTube/YouTube.yaml", 86400, "./ruleset/bm7/youtube.yaml"),
    ("rs-spotify", "classical", "yaml", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@7dd06b44f5093dd5404e1e5f3bca5452d97146ef/rule/Clash/Spotify/Spotify.yaml", 86400, "./ruleset/bm7/spotify.yaml"),
    ("rs-tiktok", "classical", "yaml", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@7dd06b44f5093dd5404e1e5f3bca5452d97146ef/rule/Clash/TikTok/TikTok.yaml", 86400, "./ruleset/bm7/tiktok.yaml"),
    ("rs-bahamut", "domain", "yaml", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/bahamut.yaml", 86400, "./ruleset/maintained/bahamut.yaml"),
    ("rs-paypal", "classical", "yaml", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@7dd06b44f5093dd5404e1e5f3bca5452d97146ef/rule/Clash/PayPal/PayPal.yaml", 86400, "./ruleset/bm7/paypal.yaml"),
    ("rs-crypto", "classical", "yaml", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@7dd06b44f5093dd5404e1e5f3bca5452d97146ef/rule/Clash/Cryptocurrency/Cryptocurrency.yaml", 86400, "./ruleset/bm7/crypto.yaml"),
    ("rs-amazon", "classical", "yaml", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@7dd06b44f5093dd5404e1e5f3bca5452d97146ef/rule/Clash/Amazon/Amazon.yaml", 86400, "./ruleset/bm7/amazon.yaml"),
    ("rs-github", "classical", "yaml", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@7dd06b44f5093dd5404e1e5f3bca5452d97146ef/rule/Clash/GitHub/GitHub.yaml", 86400, "./ruleset/bm7/github.yaml"),
    ("rs-gitlab", "classical", "yaml", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@7dd06b44f5093dd5404e1e5f3bca5452d97146ef/rule/Clash/GitLab/GitLab.yaml", 86400, "./ruleset/bm7/gitlab.yaml"),
    ("rs-docker", "classical", "yaml", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@7dd06b44f5093dd5404e1e5f3bca5452d97146ef/rule/Clash/Docker/Docker.yaml", 86400, "./ruleset/bm7/docker.yaml"),
    ("rs-stackexchange", "classical", "yaml", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@7dd06b44f5093dd5404e1e5f3bca5452d97146ef/rule/Clash/Stackexchange/Stackexchange.yaml", 86400, "./ruleset/bm7/stackexchange.yaml"),
    ("rs-scholar", "classical", "yaml", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@7dd06b44f5093dd5404e1e5f3bca5452d97146ef/rule/Clash/Scholar/Scholar.yaml", 86400, "./ruleset/bm7/scholar.yaml"),
    ("rs-bbcimg", "classical", "yaml", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@7dd06b44f5093dd5404e1e5f3bca5452d97146ef/rule/Clash/BBC/BBC.yaml", 86400, "./ruleset/bm7/bbc.yaml"),
];

/// Exact 329 routing rules mirrored verbatim from XBoard `custom.clashmeta.smart.yaml`.
const DEFAULT_XBOARD_RULES: &[&str] = &[
    "DOMAIN-SUFFIX,itachi.fans,DIRECT",
    "DOMAIN,dl1.steam.clngaa.com,🧭 国内优先",
    "DOMAIN-SUFFIX,steamcontent.com,🧭 国内优先",
    "DOMAIN-SUFFIX,dl.steam.clngaa.com,🧭 国内优先",
    "DOMAIN-SUFFIX,st.dl.eccdnx.com,🧭 国内优先",
    "DOMAIN-SUFFIX,xz.pphimalayanrt.com,🧭 国内优先",
    "DOMAIN-SUFFIX,st.dl.bscstorage.net,🧭 国内优先",
    "DOMAIN-SUFFIX,st.dl.pinyuncloud.com,🧭 国内优先",
    "DOMAIN-SUFFIX,steampowered.com.8686c.com,🧭 国内优先",
    "DOMAIN-SUFFIX,steamstatic.com.8686c.com,🧭 国内优先",
    "DOMAIN-SUFFIX,wmsjsteam.com,🧭 国内优先",
    "DOMAIN,steamconnecttest.com,DIRECT",
    "RULE-SET,rs-steam-cn,DIRECT",
    "IP-CIDR,45.121.184.0/24,DIRECT,no-resolve",
    "DOMAIN-SUFFIX,dota2.com,DIRECT",
    "DOMAIN-SUFFIX,dota2.net,DIRECT",
    "DOMAIN-SUFFIX,steamserver.net,DIRECT",
    "DOMAIN,panel.itachi.fans,DIRECT",
    "DOMAIN,iplc.itachi.fans,DIRECT",
    "RULE-SET,private,DIRECT",
    "RULE-SET,lancidr,DIRECT,no-resolve",
    "GEOIP,private,DIRECT,no-resolve",
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
    "DOMAIN-SUFFIX,anthropic.com,Anthropic · Claude",
    "DOMAIN-SUFFIX,claude.ai,Anthropic · Claude",
    "DOMAIN-SUFFIX,claude.com,Anthropic · Claude",
    "DOMAIN-SUFFIX,claudeusercontent.com,Anthropic · Claude",
    "DOMAIN-SUFFIX,clau.de,Anthropic · Claude",
    "DOMAIN-SUFFIX,claudemcpclient.com,Anthropic · Claude",
    "DOMAIN-SUFFIX,claudemcpcontent.com,Anthropic · Claude",
    "DOMAIN-SUFFIX,claude.app,Anthropic · Claude",
    "DOMAIN,servd-anthropic-website.b-cdn.net,Anthropic · Claude",
    "DOMAIN-SUFFIX,workos.com,🔐 共享认证",
    "DOMAIN-SUFFIX,workos.dev,🔐 共享认证",
    "DOMAIN,challenges.cloudflare.com,🔐 共享认证",
    "DOMAIN,accounts.x.ai,🔐 共享认证",
    "DOMAIN,accounts.spacex.ai,🔐 共享认证",
    "DOMAIN,auth.x.ai,🔐 共享认证",
    "DOMAIN,auth.grok.com,🔐 共享认证",
    "DOMAIN,auth.grokusercontent.com,🔐 共享认证",
    "DOMAIN,auth.grokipedia.com,🔐 共享认证",
    "DOMAIN,default.exp-tas.com,Microsoft · Copilot",
    "DOMAIN,apple-relay.cloudflare.com,🍎 Apple",
    "DOMAIN,apple-relay.fastly-edge.com,🍎 Apple",
    "DOMAIN,cp4.cloudflare.com,🍎 Apple",
    "RULE-SET,rs-anthropic,Anthropic · Claude",
    "RULE-SET,reject,🛡 广告拦截",
    "DOMAIN-SUFFIX,chatgpt.com,OpenAI · ChatGPT",
    "DOMAIN-SUFFIX,openai.com,OpenAI · ChatGPT",
    "DOMAIN-SUFFIX,oaistatic.com,OpenAI · ChatGPT",
    "DOMAIN-SUFFIX,oaiusercontent.com,OpenAI · ChatGPT",
    "DOMAIN-SUFFIX,chatgpt.livekit.cloud,OpenAI · ChatGPT",
    "DOMAIN-SUFFIX,openaiapi-site.azureedge.net,OpenAI · ChatGPT",
    "DOMAIN-SUFFIX,openaicom.imgix.net,OpenAI · ChatGPT",
    "DOMAIN-SUFFIX,sora.com,OpenAI · ChatGPT",
    "DOMAIN-SUFFIX,crixet.com,OpenAI · ChatGPT",
    "RULE-SET,rs-openai,OpenAI · ChatGPT",
    "DOMAIN,chat.openai.com.cdn.cloudflare.net,OpenAI · ChatGPT",
    "DOMAIN,openaicomproductionae4b.blob.core.windows.net,OpenAI · ChatGPT",
    "DOMAIN,production-openaicom-storage.azureedge.net,OpenAI · ChatGPT",
    "DOMAIN,openai-api.arkoselabs.com,OpenAI · ChatGPT",
    "DOMAIN-SUFFIX,oaistatsig.com,OpenAI · ChatGPT",
    "DOMAIN,cdn.openaimerge.com,OpenAI · ChatGPT",
    "DOMAIN-SUFFIX,x.ai,xAI · Grok",
    "DOMAIN-SUFFIX,grok.com,xAI · Grok",
    "DOMAIN-SUFFIX,grok.x.com,xAI · Grok",
    "DOMAIN-SUFFIX,grokipedia.com,xAI · Grok",
    "DOMAIN-SUFFIX,grokusercontent.com,xAI · Grok",
    "RULE-SET,rs-xai,xAI · Grok",
    "DOMAIN-SUFFIX,copilot.microsoft.com,Microsoft · Copilot",
    "DOMAIN-SUFFIX,githubcopilot.com,Microsoft · Copilot",
    "DOMAIN,copilot.github.com,Microsoft · Copilot",
    "DOMAIN,copilot-proxy.githubusercontent.com,Microsoft · Copilot",
    "DOMAIN,copilot-telemetry.githubusercontent.com,Microsoft · Copilot",
    "DOMAIN,copilot-workspace.githubnext.com,Microsoft · Copilot",
    "DOMAIN,origin-tracker.githubusercontent.com,Microsoft · Copilot",
    "DOMAIN,sydney.bing.com,Microsoft · Copilot",
    "DOMAIN-SUFFIX,bingapis.com,Microsoft · Copilot",
    "DOMAIN-SUFFIX,edgeservices.bing.com,Microsoft · Copilot",
    "DOMAIN,gateway.bingviz.microsoft.net,Microsoft · Copilot",
    "DOMAIN,gateway.bingviz.microsoftapp.net,Microsoft · Copilot",
    "DOMAIN-SUFFIX,copilot.com,Microsoft · Copilot",
    "DOMAIN-SUFFIX,copilot.ai,Microsoft · Copilot",
    "DOMAIN-SUFFIX,copilot.cloud.microsoft,Microsoft · Copilot",
    "DOMAIN-SUFFIX,perplexity.ai,Perplexity",
    "DOMAIN-SUFFIX,perplexity.com,Perplexity",
    "DOMAIN-SUFFIX,pplx.ai,Perplexity",
    "DOMAIN,ppl-ai-file-upload.s3.amazonaws.com,Perplexity",
    "DOMAIN,pplx-res.cloudinary.com,Perplexity",
    "RULE-SET,rs-perplexity,Perplexity",
    "DOMAIN-SUFFIX,cursor.com,Cursor",
    "DOMAIN-SUFFIX,cursor.sh,Cursor",
    "DOMAIN-SUFFIX,cursor-cdn.com,Cursor",
    "DOMAIN-SUFFIX,cursorapi.com,Cursor",
    "DOMAIN-SUFFIX,cursorvm.com,Cursor",
    "DOMAIN-SUFFIX,anysphere.co,Cursor",
    "RULE-SET,rs-cursor,Cursor",
    "DOMAIN,anysphere-binaries.s3.us-east-1.amazonaws.com,Cursor",
    "DOMAIN,cloud-agent-artifacts.s3.us-east-1.amazonaws.com,Cursor",
    "DOMAIN-SUFFIX,meta.ai,Meta · AI",
    "DOMAIN,ai.meta.com,Meta · AI",
    "DOMAIN,aistudio.google.com,Google · Gemini",
    "DOMAIN,notebooklm.google.com,Google · Gemini",
    "DOMAIN,generativelanguage.googleapis.com,Google · Gemini",
    "DOMAIN-SUFFIX,notebooklm.google,Google · Gemini",
    "DOMAIN-SUFFIX,notebook.google,Google · Gemini",
    "DOMAIN-SUFFIX,jules.google,Google · Gemini",
    "DOMAIN-SUFFIX,antigravity.google,Google · Gemini",
    "RULE-SET,rs-gemini,Google · Gemini",
    "DOMAIN-SUFFIX,huggingface.co,🤖 其它 AI",
    "DOMAIN-SUFFIX,hf.co,🤖 其它 AI",
    "DOMAIN-SUFFIX,openrouter.ai,🤖 其它 AI",
    "DOMAIN-SUFFIX,groq.com,🤖 其它 AI",
    "DOMAIN-SUFFIX,together.ai,🤖 其它 AI",
    "DOMAIN-SUFFIX,together.xyz,🤖 其它 AI",
    "DOMAIN-SUFFIX,fireworks.ai,🤖 其它 AI",
    "DOMAIN-SUFFIX,replicate.com,🤖 其它 AI",
    "DOMAIN-SUFFIX,fal.ai,🤖 其它 AI",
    "DOMAIN-SUFFIX,mistral.ai,🤖 其它 AI",
    "DOMAIN-SUFFIX,cohere.com,🤖 其它 AI",
    "DOMAIN-SUFFIX,cohere.ai,🤖 其它 AI",
    "DOMAIN-SUFFIX,character.ai,🤖 其它 AI",
    "DOMAIN-SUFFIX,poe.com,🤖 其它 AI",
    "DOMAIN-SUFFIX,midjourney.com,🤖 其它 AI",
    "DOMAIN-SUFFIX,runwayml.com,🤖 其它 AI",
    "DOMAIN-SUFFIX,pika.art,🤖 其它 AI",
    "DOMAIN-SUFFIX,elevenlabs.io,🤖 其它 AI",
    "DOMAIN-SUFFIX,lmarena.ai,🤖 其它 AI",
    "DOMAIN-SUFFIX,lmsys.org,🤖 其它 AI",
    "DOMAIN-SUFFIX,phind.com,🤖 其它 AI",
    "DOMAIN-SUFFIX,genspark.ai,🤖 其它 AI",
    "DOMAIN-SUFFIX,windsurf.com,🤖 其它 AI",
    "DOMAIN-SUFFIX,codeium.com,🤖 其它 AI",
    "DOMAIN-SUFFIX,v0.dev,🤖 其它 AI",
    "DOMAIN-SUFFIX,v0.app,🤖 其它 AI",
    "DOMAIN-SUFFIX,cerebras.ai,🤖 其它 AI",
    "DOMAIN-SUFFIX,novita.ai,🤖 其它 AI",
    "DOMAIN-SUFFIX,hf.space,🤖 其它 AI",
    "DOMAIN-SUFFIX,endpoints.huggingface.cloud,🤖 其它 AI",
    "DOMAIN-SUFFIX,replicate.delivery,🤖 其它 AI",
    "DOMAIN-SUFFIX,fal.run,🤖 其它 AI",
    "DOMAIN-SUFFIX,fal.media,🤖 其它 AI",
    "DOMAIN-SUFFIX,codeiumdata.com,🤖 其它 AI",
    "DOMAIN-SUFFIX,windsurf.build,🤖 其它 AI",
    "DOMAIN-SUFFIX,devin.ai,🤖 其它 AI",
    "DOMAIN-SUFFIX,arena.ai,🤖 其它 AI",
    "DOMAIN-SUFFIX,trae.ai,🤖 其它 AI",
    "DOMAIN,trae-api-sg.mchost.guru,🤖 其它 AI",
    "DOMAIN-SUFFIX,marscode.com,🤖 其它 AI",
    "DOMAIN-SUFFIX,devinenterprise.com,🤖 其它 AI",
    "DOMAIN-SUFFIX,cnki.net,🧭 国内优先",
    "DOMAIN-SUFFIX,wanfangdata.com,🧭 国内优先",
    "DOMAIN-SUFFIX,wanfangdata.com.cn,🧭 国内优先",
    "DOMAIN-SUFFIX,cqvip.com,🧭 国内优先",
    "DOMAIN-SUFFIX,openreview.net,🎓 学术检索",
    "DOMAIN-SUFFIX,aclanthology.org,🎓 学术检索",
    "DOMAIN-SUFFIX,mlr.press,🎓 学术检索",
    "DOMAIN-SUFFIX,overleaf.com,🎓 学术检索",
    "DOMAIN-SUFFIX,overleafusercontent.com,🎓 学术检索",
    "DOMAIN-SUFFIX,openalex.org,🎓 学术检索",
    "DOMAIN-SUFFIX,alphaxiv.org,🎓 学术检索",
    "DOMAIN-SUFFIX,medrxiv.org,🎓 学术检索",
    "DOMAIN-SUFFIX,zenodo.org,🎓 学术检索",
    "DOMAIN-SUFFIX,elicit.com,🎓 学术检索",
    "DOMAIN-SUFFIX,consensus.app,🎓 学术检索",
    "DOMAIN-SUFFIX,scite.ai,🎓 学术检索",
    "RULE-SET,rs-scholar,🎓 学术检索",
    "DOMAIN,mavenregistryv2prod.blob.core.windows.net,🐱 GitHub",
    "DOMAIN,npmregistryv2prod.blob.core.windows.net,🐱 GitHub",
    "DOMAIN,nugetregistryv2prod.blob.core.windows.net,🐱 GitHub",
    "DOMAIN,rubygemsregistryv2prod.blob.core.windows.net,🐱 GitHub",
    "RULE-SET,rs-github-affinity,🐱 GitHub",
    "RULE-SET,rs-github,🐱 GitHub",
    "DOMAIN-SUFFIX,github.com,🐱 GitHub",
    "DOMAIN-SUFFIX,githubusercontent.com,🐱 GitHub",
    "DOMAIN-SUFFIX,githubassets.com,🐱 GitHub",
    "DOMAIN-SUFFIX,github.io,🐱 GitHub",
    "DOMAIN-SUFFIX,github.dev,🐱 GitHub",
    "DOMAIN-SUFFIX,githubapp.com,🐱 GitHub",
    "DOMAIN-SUFFIX,githubstatus.com,🐱 GitHub",
    "DOMAIN-SUFFIX,ghcr.io,🐱 GitHub",
    "DOMAIN-SUFFIX,git.io,🐱 GitHub",
    "DOMAIN-SUFFIX,gh.io,🐱 GitHub",
    "DOMAIN-SUFFIX,npmjs.com,🐱 GitHub",
    "DOMAIN-SUFFIX,npmjs.org,🐱 GitHub",
    "DOMAIN-SUFFIX,octocaptcha.com,🐱 GitHub",
    "DOMAIN,github-cloud.s3.amazonaws.com,🐱 GitHub",
    r"DOMAIN-REGEX,^github-production-release-asset-[0-9A-Za-z]{6}\.s3\.amazonaws\.com$,🐱 GitHub",
    "RULE-SET,rs-gitlab,🐱 GitHub",
    "DOMAIN-SUFFIX,dhi.io,🐱 GitHub",
    "DOMAIN,docker-pinata-support.s3.amazonaws.com,🐱 GitHub",
    "RULE-SET,rs-docker,🐱 GitHub",
    "RULE-SET,rs-stackexchange,🐱 GitHub",
    "DOMAIN-SUFFIX,pypi.org,🐱 GitHub",
    "DOMAIN-SUFFIX,pythonhosted.org,🐱 GitHub",
    "DOMAIN-SUFFIX,crates.io,🐱 GitHub",
    "DOMAIN-SUFFIX,rust-lang.org,🐱 GitHub",
    "DOMAIN-SUFFIX,jetbrains.com,🐱 GitHub",
    "RULE-SET,rs-bbcimg,📰 国际媒体",
    "DOMAIN-SUFFIX,nytimes.com,📰 国际媒体",
    "DOMAIN-SUFFIX,reuters.com,📰 国际媒体",
    "DOMAIN-SUFFIX,wsj.com,📰 国际媒体",
    "DOMAIN-SUFFIX,economist.com,📰 国际媒体",
    "DOMAIN-SUFFIX,ft.com,📰 国际媒体",
    "DOMAIN-SUFFIX,bloomberg.com,📰 国际媒体",
    "DOMAIN-SUFFIX,cnn.com,📰 国际媒体",
    "DOMAIN-SUFFIX,nbcnews.com,📰 国际媒体",
    "DOMAIN-SUFFIX,nyt.com,📰 国际媒体",
    "DOMAIN-SUFFIX,nyt.net,📰 国际媒体",
    "DOMAIN-SUFFIX,nytimg.com,📰 国际媒体",
    "DOMAIN-SUFFIX,nyti.ms,📰 国际媒体",
    "DOMAIN-SUFFIX,reutersmedia.net,📰 国际媒体",
    "DOMAIN-SUFFIX,reut.rs,📰 国际媒体",
    "DOMAIN-SUFFIX,reuters.tv,📰 国际媒体",
    "DOMAIN-SUFFIX,wsj.net,📰 国际媒体",
    "DOMAIN-SUFFIX,wsjplus.com,📰 国际媒体",
    "DOMAIN-SUFFIX,ftchinese.com,📰 国际媒体",
    "DOMAIN-SUFFIX,bwbx.io,📰 国际媒体",
    "DOMAIN-SUFFIX,gotraffic.net,📰 国际媒体",
    "DOMAIN-SUFFIX,s-nbcnews.com,📰 国际媒体",
    "DOMAIN-SUFFIX,cnn.io,📰 国际媒体",
    "DOMAIN-SUFFIX,cnn.it,📰 国际媒体",
    "DOMAIN-SUFFIX,theguardian.com,📰 国际媒体",
    "DOMAIN-SUFFIX,guim.co.uk,📰 国际媒体",
    "DOMAIN-SUFFIX,guardianapis.com,📰 国际媒体",
    "DOMAIN-SUFFIX,gu-web.net,📰 国际媒体",
    "DOMAIN-SUFFIX,abcnews.com,📰 国际媒体",
    "DOMAIN,abcnews.go.com,📰 国际媒体",
    "DOMAIN-SUFFIX,abcnews.edgesuite.net,📰 国际媒体",
    "DOMAIN-SUFFIX,nationalgeographic.com,📰 国际媒体",
    "DOMAIN-SUFFIX,nationalgeographicpartners.com,📰 国际媒体",
    "DOMAIN-SUFFIX,natgeomaps.com,📰 国际媒体",
    "DOMAIN-SUFFIX,ngeo.com,📰 国际媒体",
    "DOMAIN-SUFFIX,guardianapps.co.uk,📰 国际媒体",
    "DOMAIN-SUFFIX,guimcode.co.uk,📰 国际媒体",
    "DOMAIN-SUFFIX,theguardiandns.com,📰 国际媒体",
    "DOMAIN-SUFFIX,gvt1.com,🌐 Google 服务",
    "DOMAIN-SUFFIX,gvt2.com,🌐 Google 服务",
    "DOMAIN-SUFFIX,capcut.com,🚀 节点选择",
    "DOMAIN,www.amazon.com,🛒 Amazon",
    "DOMAIN,fls-na.amazon.com,🛒 Amazon",
    "DOMAIN-SUFFIX,media-amazon.com,🛒 Amazon",
    "RULE-SET,rs-discord,💬 Discord",
    "RULE-SET,rs-whatsapp,💬 WhatsApp",
    "RULE-SET,rs-reddit,👽 Reddit",
    "RULE-SET,rs-twitch,🎮 Twitch",
    "RULE-SET,rs-notion,📝 Notion",
    "RULE-SET,rs-zoom,📹 Zoom",
    "DOMAIN-SUFFIX,zoomgov.com,📹 Zoom",
    "DOMAIN,e13252.dscg.akamaiedge.net,🎬 Netflix",
    "DOMAIN,h-netflix.online-metrix.net,🎬 Netflix",
    "DOMAIN-SUFFIX,flxvpn.net,🎬 Netflix",
    "DOMAIN-SUFFIX,netflix.com.au,🎬 Netflix",
    "DOMAIN-SUFFIX,netflixstudios.com,🎬 Netflix",
    r"DOMAIN-REGEX,(^|\.)apiproxy-device-prod-nlb-.+\.amazonaws\.com$,🎬 Netflix",
    r"DOMAIN-REGEX,(^|\.)apiproxy-website-nlb-prod-.+\.amazonaws\.com$,🎬 Netflix",
    r"DOMAIN-REGEX,(^|\.)dualstack\.apiproxy-.+\.amazonaws\.com$,🎬 Netflix",
    r"DOMAIN-REGEX,(^|\.)dualstack\.ichnaea-web-.+\.amazonaws\.com$,🎬 Netflix",
    "PROCESS-NAME,com.netflix.mediaclient,🎬 Netflix",
    "RULE-SET,rs-netflix,🎬 Netflix",
    "DOMAIN-SUFFIX,abcnews.edgesuite.net,🐭 Disney+",
    "DOMAIN-SUFFIX,disney.demdex.net,🐭 Disney+",
    "DOMAIN-SUFFIX,disney.my.sentry.io,🐭 Disney+",
    "DOMAIN-SUFFIX,disneyplus.com.ssl.sc.omtrdc.net,🐭 Disney+",
    "DOMAIN-SUFFIX,dlp-media.com,🐭 Disney+",
    "DOMAIN-SUFFIX,dssedge.com,🐭 Disney+",
    "DOMAIN-SUFFIX,espn.hb.omtrdc.net,🐭 Disney+",
    "DOMAIN-SUFFIX,espndotcom.tt.omtrdc.net,🐭 Disney+",
    "PROCESS-NAME,com.disney.datg.videoplatforms.android.abc,🐭 Disney+",
    "PROCESS-NAME,com.disney.disneyplus,🐭 Disney+",
    "RULE-SET,rs-disney,🐭 Disney+",
    "DOMAIN-SUFFIX,bcbolthboa-a.akamaihd.net,🍿 HBO",
    "DOMAIN-SUFFIX,dai3fd1oh325y.cloudfront.net,🍿 HBO",
    "DOMAIN-SUFFIX,hboasia1-i.akamaihd.net,🍿 HBO",
    "DOMAIN-SUFFIX,hboasia2-i.akamaihd.net,🍿 HBO",
    "DOMAIN-SUFFIX,hboasia3-i.akamaihd.net,🍿 HBO",
    "DOMAIN-SUFFIX,hboasia4-i.akamaihd.net,🍿 HBO",
    "DOMAIN-SUFFIX,hboasia5-i.akamaihd.net,🍿 HBO",
    "DOMAIN-SUFFIX,hboasialive.akamaized.net,🍿 HBO",
    "DOMAIN-SUFFIX,hbogeo.cust.footprint.net,🍿 HBO",
    "DOMAIN-SUFFIX,hbogoprod-vod.akamaized.net,🍿 HBO",
    "DOMAIN-SUFFIX,hbolb.onwardsmg.com,🍿 HBO",
    "DOMAIN-SUFFIX,hbounify-prod.evergent.com,🍿 HBO",
    "DOMAIN-SUFFIX,now-ashare.com,🍿 HBO",
    "DOMAIN-SUFFIX,now-tv.com,🍿 HBO",
    "DOMAIN-SUFFIX,now.com,🍿 HBO",
    "DOMAIN-SUFFIX,now.com.hk,🍿 HBO",
    "DOMAIN-SUFFIX,nowe.com,🍿 HBO",
    "DOMAIN-SUFFIX,nowe.hk,🍿 HBO",
    "DOMAIN-SUFFIX,warnermediacdn.com,🍿 HBO",
    "PROCESS-NAME,com.hbo.hbonow,🍿 HBO",
    "RULE-SET,rs-hbo,🍿 HBO",
    "DOMAIN,atv-ps.amazon.com,🎬 Prime Video",
    "DOMAIN,avodmp4s3ww-a.akamaihd.net,🎬 Prime Video",
    "DOMAIN-SUFFIX,aiv-delivery.net,🎬 Prime Video",
    "DOMAIN-SUFFIX,pv-cdn.net,🎬 Prime Video",
    "DOMAIN-KEYWORD,avoddashs,🎬 Prime Video",
    "RULE-SET,rs-primevideo,🎬 Prime Video",
    "RULE-SET,rs-youtube,📺 YouTube",
    "RULE-SET,rs-spotify,🎵 Spotify",
    "RULE-SET,rs-tiktok,📱 TikTok",
    "RULE-SET,rs-bahamut,🎮 Bahamut",
    "RULE-SET,rs-paypal,💰 PayPal",
    "RULE-SET,rs-crypto,🪙 加密货币",
    "RULE-SET,rs-affinity-twitter,🐦 Twitter",
    "RULE-SET,rs-affinity-instagram,📸 Instagram",
    "RULE-SET,rs-affinity-facebook,💬 Facebook",
    "RULE-SET,rs-affinity-telegram,📲 Telegram",
    "RULE-SET,telegramcidr,📲 Telegram,no-resolve",
    "IP-CIDR,160.79.104.0/23,Anthropic · Claude,no-resolve",
    "IP-CIDR6,2607:6bc0::/48,Anthropic · Claude,no-resolve",
    "RULE-SET,rs-affinity-icloud,🍎 Apple",
    "RULE-SET,rs-affinity-apple,🍎 Apple",
    "RULE-SET,rs-microsoft,Ⓜ️ Microsoft",
    "RULE-SET,rs-google,🌐 Google 服务",
    "RULE-SET,rs-affinity-steam,🎮 Steam",
    "RULE-SET,rs-amazon,🛒 Amazon",
    "RULE-SET,rs-affinity-bilibili,📺 Bilibili",
    "RULE-SET,direct,🧭 国内优先",
    "RULE-SET,cncidr,🧭 国内优先,no-resolve",
    "RULE-SET,rs-cn,🧭 国内优先",
    "GEOIP,cn,🧭 国内优先,no-resolve",
    "RULE-SET,gfw,🚀 节点选择",
    "RULE-SET,proxy,🚀 节点选择",
    "MATCH,🐟 漏网之鱼",
];

/// Build the canonical 50-entry XBoard `rule-providers` JSON block.
pub fn default_xboard_rule_providers() -> serde_json::Value {
    let mut map = serde_json::Map::with_capacity(DEFAULT_XBOARD_RULE_PROVIDERS.len());
    for &(name, behavior, format, url, interval, path) in DEFAULT_XBOARD_RULE_PROVIDERS {
        map.insert(
            name.to_string(),
            serde_json::json!({
                "type": "http",
                "behavior": behavior,
                "format": format,
                "url": url,
                "interval": interval,
                "path": path,
            }),
        );
    }
    serde_json::Value::Object(map)
}

/// All inputs required to render a deterministic Mihomo `config.yaml`.
#[derive(Debug, Clone)]
pub struct MihomoConfigInput<'a> {
    pub gateway_mode: &'a str,
    pub route_mode: &'a str,
    pub listen_port: u16,
    pub redir_port: u16,
    pub tproxy_port: u16,
    pub dns_port: u16,
    pub routing_mark: Option<u32>,
    pub allow_lan: bool,
    pub ipv6_policy: &'a str,
    pub cn_bypass: bool,
    pub adblock_enabled: bool,
    pub template_preset: &'a str,
    pub custom_rules: &'a [String],
    pub topology: Option<&'a VpnTopologySnapshot>,
    pub subscription_profile: Option<&'a ResolvedSubscriptionProfile>,
    pub template: Option<&'a VpnTemplatePayload>,
    pub bridge_port: u16,
    pub bridge_secret: &'a str,
    pub ctrl_port: u16,
    pub ctrl_secret: &'a str,
    pub extra_exclude_ips: &'a [String],
}

/// Compact group summary carried on [`MihomoRenderedConfig`] so offline status previews
/// and startup smart-default selection share the exact rendered proxy-groups model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedGroupSummary {
    pub name: String,
    pub kind: &'static str,
    pub proxies: Vec<String>,
    pub default_selected: Option<String>,
}

/// Compact native/bridge outbound summary carried on [`MihomoRenderedConfig`] matching
/// `mihomo_api::MihomoProxiesSnapshot::to_localapi_groups_json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedOutboundSummary {
    pub name: String,
    pub protocol: String,
}

/// Output of [`render_mihomo_config`].
#[derive(Debug, Clone)]
pub struct MihomoRenderedConfig {
    pub yaml: String,
    pub tls_fallback_enabled: bool,
    pub effective_rules: Vec<String>,
    pub proxy_names: Vec<String>,
    pub group_names: Vec<String>,
    pub rendered_groups: Vec<RenderedGroupSummary>,
    pub rendered_outbounds: Vec<RenderedOutboundSummary>,
    /// `true` only when falling back to the legacy loopback SmartExitBridge (`mhvf1`).
    /// `false` when rendering native direct subscription proxies (the primary path).
    pub uses_legacy_bridge: bool,
    /// `true` when compiled via the minimal standalone `GameOnly` TUN branch (Daily VPN OFF + Boost ON).
    pub game_only_mode: bool,
    /// `true` when hidden loopback SOCKS5 outbound `__mh_game_accel__` was emitted in YAML `proxies:`.
    pub hidden_game_accel_emitted: bool,
    /// Exact `(socks5_port, adapter_gen)` of the live `GameAccelRuntime` loopback adapter
    /// baked into `__mh_game_accel__` so publication can verify it has not changed or stopped
    /// mid-activation (`R5 P1-03`).
    pub rendered_game_accel_adapter: Option<(u16, u64)>,
    /// Non-None when `strict_pinned_target` requested an Exit that does not exist in compiled targets.
    pub unresolved_pinned_game_target: Option<String>,
    /// `true` when the rendered Mihomo YAML enables a TUN interface across ANY
    /// mode (`GameOnly`, `Proxy+Game` surgical TUN, `Tun+Game`, or router `utun`) (`Codex R3 #7`).
    pub tun_enabled: bool,
    /// Exact normalized `extra_exclude_ips` snapshot baked into this rendered YAML
    /// so `VpnRuntimeManager` commits it ONLY after activation succeeds (`Codex R3 #8`).
    pub tun_extra_exclude_ips: Vec<String>,
    /// Exact final rendered Mihomo proxy candidates derived strictly from MeshHarbor's
    /// `auto` subscription nodes (preserving post-override collision renames and excluding
    /// user-prepended/appended override proxies).
    pub auto_protocol_candidates:
        Vec<meshharbor_vpn_core::protocol_selector::ProxyProtocolCandidate>,
}

impl MihomoRenderedConfig {
    /// Produce the same `{ "groups": [...], "outbounds": [...] }` LocalAPI JSON shape as
    /// live `MihomoProxiesSnapshot::to_localapi_groups_json`, enabling accurate offline
    /// subscription previews in CLI and Desktop before Mihomo starts.
    pub fn to_localapi_groups_json(
        &self,
        group_selections: &BTreeMap<String, String>,
    ) -> serde_json::Value {
        let groups_json: Vec<serde_json::Value> = self
            .rendered_groups
            .iter()
            .map(|g| {
                let selected = group_selections
                    .get(&g.name)
                    .filter(|want| g.proxies.iter().any(|m| m == *want))
                    .map(String::as_str)
                    .or_else(|| {
                        if g.kind == "select" {
                            g.default_selected
                                .as_deref()
                                .filter(|want| g.proxies.iter().any(|m| m == *want))
                        } else {
                            None
                        }
                    })
                    .or_else(|| g.proxies.first().map(String::as_str));
                let members: Vec<serde_json::Value> = g
                    .proxies
                    .iter()
                    .map(|m| {
                        serde_json::json!({
                            "name": m,
                            "rtt_ms": serde_json::Value::Null,
                            "error": serde_json::Value::Null,
                        })
                    })
                    .collect();
                serde_json::json!({
                    "name": g.name,
                    "type": g.kind,
                    "selected": selected,
                    "members": members,
                })
            })
            .collect();

        let mut outbounds: Vec<serde_json::Value> = self
            .rendered_outbounds
            .iter()
            .map(|o| {
                serde_json::json!({
                    "name": o.name,
                    "type": o.protocol,
                    "rtt_ms": serde_json::Value::Null,
                })
            })
            .collect();
        outbounds.sort_by(|a, b| {
            a.get("name")
                .and_then(serde_json::Value::as_str)
                .cmp(&b.get("name").and_then(serde_json::Value::as_str))
        });

        serde_json::json!({
            "groups": groups_json,
            "outbounds": outbounds,
        })
    }
}

fn protocol_display_name(transport: &RenderedProxyTransport) -> String {
    match transport {
        RenderedProxyTransport::LegacyBridge { .. } => "MHVF".to_string(),
        RenderedProxyTransport::Native { protocol, .. } => match protocol {
            NormalizedProxyProtocol::Ss2022 { .. } | NormalizedProxyProtocol::Shadowsocks { .. } => {
                "Shadowsocks".to_string()
            }
            NormalizedProxyProtocol::VlessReality { .. } | NormalizedProxyProtocol::Vless { .. } => {
                "Vless".to_string()
            }
            NormalizedProxyProtocol::Vmess { .. } => "Vmess".to_string(),
            NormalizedProxyProtocol::Trojan { .. } => "Trojan".to_string(),
            NormalizedProxyProtocol::Hysteria2 { .. } => "Hysteria2".to_string(),
            NormalizedProxyProtocol::GenericClash { proxy_type, .. } => proxy_type.clone(),
        },
    }
}

#[derive(Debug, Clone)]
enum RenderedProxyTransport {
    LegacyBridge {
        node_id: String,
    },
    Native {
        server: String,
        port: u16,
        protocol: NormalizedProxyProtocol,
    },
}

#[derive(Debug, Clone)]
struct RenderedProxy {
    name: String,
    region_code: String,
    region_label: Option<String>,
    city: Option<String>,
    transport: RenderedProxyTransport,
    auto_candidate: Option<meshharbor_vpn_core::protocol_selector::ProxyProtocolCandidate>,
}

#[derive(Debug, Clone)]
struct RenderedGroup {
    name: String,
    kind: &'static str,
    proxies: Vec<String>,
    default_selected: Option<String>,
    url: Option<String>,
    interval: Option<u32>,
    tolerance: Option<u32>,
    strategy: Option<String>,
    lazy: bool,
}

fn yaml_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

fn push_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push(' ');
    }
}

/// Deterministically serialize a `serde_json::Value` as clean YAML block syntax.
fn emit_json_as_yaml(out: &mut String, val: &serde_json::Value, indent: usize) {
    match val {
        serde_json::Value::Null => out.push_str("null\n"),
        serde_json::Value::Bool(b) => {
            out.push_str(if *b { "true\n" } else { "false\n" });
        }
        serde_json::Value::Number(n) => {
            out.push_str(&n.to_string());
            out.push('\n');
        }
        serde_json::Value::String(s) => {
            out.push_str(&yaml_str(s));
            out.push('\n');
        }
        serde_json::Value::Array(arr) => {
            if arr.is_empty() {
                out.push_str("[]\n");
                return;
            }
            for item in arr {
                push_indent(out, indent);
                match item {
                    serde_json::Value::Object(m) if !m.is_empty() => {
                        out.push_str("-\n");
                        emit_json_as_yaml(out, &serde_json::Value::Object(m.clone()), indent + 2);
                    }
                    serde_json::Value::Array(a) if !a.is_empty() => {
                        out.push_str("-\n");
                        emit_json_as_yaml(out, &serde_json::Value::Array(a.clone()), indent + 2);
                    }
                    scalar => {
                        out.push_str("- ");
                        emit_json_as_yaml(out, scalar, indent + 2);
                    }
                }
            }
        }
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}\n");
                return;
            }
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.cmp(b));
            for (k, v) in entries {
                push_indent(out, indent);
                out.push_str(&yaml_str(k));
                out.push(':');
                match v {
                    serde_json::Value::Object(m) if !m.is_empty() => {
                        out.push('\n');
                        emit_json_as_yaml(out, v, indent + 2);
                        let _ = m;
                    }
                    serde_json::Value::Array(a) if !a.is_empty() => {
                        out.push('\n');
                        emit_json_as_yaml(out, v, indent + 2);
                        let _ = a;
                    }
                    _ => {
                        out.push(' ');
                        emit_json_as_yaml(out, v, indent + 2);
                    }
                }
            }
        }
    }
}

fn normalize_mihomo_mode(route_mode: &str) -> &'static str {
    match route_mode.trim().to_ascii_lowercase().as_str() {
        "global" => "global",
        "direct" => "direct",
        _ => "rule",
    }
}

fn ipv6_enabled(policy: &str) -> bool {
    matches!(
        policy.trim().to_ascii_lowercase().as_str(),
        "dual_stack" | "dual-stack" | "proxy"
    )
}

/// Separate DNS AAAA resolution policy from TUN IPv6 routing policy for standalone `GameOnly`
/// (`R7 P1-10`): under default `prefer_ipv4` / `allow_direct`, non-game IPv6 traffic bypasses
/// TUN (via `tun.inet6-address: []`) while intercepted DNS still resolves `AAAA` records so
/// unrelated IPv6-only hosts remain reachable. Only explicit `disable` / `block_on_v4_only`
/// suppresses `AAAA` DNS answers.
fn game_only_dns_ipv6_enabled(policy: &str) -> bool {
    !matches!(
        policy.trim().to_ascii_lowercase().as_str(),
        "disable" | "block_on_v4_only" | "block-on-v4-only"
    )
}

/// Percent-decode a URL `#fragment` matching Go `net/url.Parse` decoding of Mihomo DNS upstream
/// fragments (`config/config.go:parseNameServer`, `R7 P1-11`).
fn percent_decode_dns_fragment(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn local_os_interface_names() -> HashSet<String> {
    if_addrs::get_if_addrs()
        .map(|list| list.into_iter().map(|iface| iface.name).collect())
        .unwrap_or_default()
}

/// Validate whether a DNS upstream string inherited from Daily settings or `global_override`
/// can work inside standalone `GameOnly` (where `proxy-groups: []` and only built-in outbounds
/// + any rendered GameOnly TCP proxy exist, `R7 P1-11`).
///
/// Mirrors `mihomo`'s `config/config.go:parseNameServer` and `tunnel/dns_dialer.go`:
/// - Drops `ts://`, `tailscale://`, `et://`, `easytier://` unless the referenced proxy exists
///   in `available_targets`.
/// - Drops `dhcp://<iface>` (other than `dhcp://system`) unless `<iface>` is a real local OS
///   network interface.
/// - Parses `#fragment` `&`-separated tokens: bare tokens without `=` select `ProxyName`
///   (looked up in Mihomo `Proxies()` first, then as a local OS interface name). Keeps built-in
///   targets (`DIRECT`, `REJECT`, `REJECT-DROP`, `PASS`, `COMPATIBLE`, `RULES`) and rendered
///   GameOnly proxies; drops known absent Daily proxies/groups and unknown proxy names that do
///   not match a real local OS interface; preserves genuine local OS interface bindings!
fn game_only_dns_upstream_supported(
    raw: &str,
    available_targets: &HashSet<&str>,
    known_absent_targets: &HashSet<String>,
    iface_exists: &dyn Fn(&str) -> bool,
) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let (base, frag_opt) = match trimmed.split_once('#') {
        Some((b, f)) => (b.trim(), Some(f)),
        None => (trimmed, None),
    };
    if base.is_empty() {
        return false;
    }

    let base_lower = base.to_ascii_lowercase();
    for scheme in ["ts://", "tailscale://", "et://", "easytier://"] {
        if let Some(rest) = base_lower
            .strip_prefix(scheme)
            .and_then(|_| base.get(scheme.len()..))
        {
            let host = rest
                .split(['/', '?', ':'])
                .next()
                .unwrap_or("")
                .trim();
            if host.is_empty() || !available_targets.contains(host) {
                return false;
            }
        }
    }
    if base_lower.starts_with("dhcp://")
        && let Some(rest) = base.get("dhcp://".len()..)
    {
        let iface = rest.trim();
        if iface.is_empty() {
            return false;
        }
        if !iface.eq_ignore_ascii_case("system") && !iface_exists(iface) {
            return false;
        }
    }

    if let Some(frag) = frag_opt {
        let decoded = percent_decode_dns_fragment(frag);
        let mut proxy_name = String::new();
        for token in decoded.split('&') {
            if !token.contains('=') {
                proxy_name = token.to_string();
            }
        }
        if !proxy_name.is_empty() {
            if available_targets.contains(proxy_name.as_str()) {
                return true;
            }
            if known_absent_targets.contains(proxy_name.as_str()) {
                return false;
            }
            return iface_exists(&proxy_name);
        }
    }

    true
}

/// Sanitize a `global_override.dns.nameserver-policy` key for standalone `GameOnly`
/// (which emits zero `rule-providers`, `R8 P1-02`):
/// Mirrors Mihomo `config/config.go:parseNameServerPolicy`:
/// - Drops keys prefixed with `rule-set:` (single or comma-separated).
/// - Keeps `geosite:...` keys verbatim (Mihomo splits `geosite:a,b` as geosite entries).
/// - For comma-separated domain keys (e.g. `"+.corp.internal,rule-set:corp-private"`),
///   strips any subkey starting with `rule-set:` and rejoins remaining subkeys so valid
///   corporate domains survive while omitted rule-sets never fail `mihomo -t`!
fn sanitize_game_only_ns_policy_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("rule-set:") {
        return None;
    }
    if lower.starts_with("geosite:") {
        return Some(trimmed.to_string());
    }
    if trimmed.contains(',') {
        let kept: Vec<&str> = trimmed
            .split(',')
            .map(str::trim)
            .filter(|sub| {
                !sub.is_empty() && !sub.to_ascii_lowercase().starts_with("rule-set:")
            })
            .collect();
        if kept.is_empty() {
            return None;
        }
        return Some(kept.join(","));
    }
    Some(trimmed.to_string())
}

fn sanitize_game_only_dns_upstreams(
    servers: &[String],
    available_targets: &HashSet<&str>,
    known_absent_targets: &HashSet<String>,
    iface_exists: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    servers
        .iter()
        .filter(|s| {
            game_only_dns_upstream_supported(
                s,
                available_targets,
                known_absent_targets,
                iface_exists,
            )
        })
        .cloned()
        .collect()
}

fn is_reserved_builtin(name: &str) -> bool {
    name.eq_ignore_ascii_case("DIRECT") || name.eq_ignore_ascii_case("REJECT")
}

fn is_reserved_proxy_name(name: &str) -> bool {
    is_reserved_builtin(name) || is_hidden_internal_outbound(name)
}

/// Build deduplicated proxy entries.
///
/// Primary path: direct native Mihomo proxies from `subscription_profile` (when
/// present, allowed, and non-empty).
/// Legacy fallback: loopback `mhvf1` SmartExitBridge entries from `topology` ONLY
/// when no subscription profile exists yet.
fn build_proxies(
    subscription_profile: Option<&ResolvedSubscriptionProfile>,
    topology: Option<&VpnTopologySnapshot>,
) -> (Vec<RenderedProxy>, bool) {
    if let Some(sub) = subscription_profile
        && sub.allowed
        && !sub.nodes.is_empty()
    {
        let is_auto = sub.profile_id == super::subscriptions::AUTO_PROFILE_ID;
        let mut used_names: HashSet<String> = HashSet::new();
        let mut out = Vec::with_capacity(sub.nodes.len());
        for node in &sub.nodes {
            if let Some(mut rp) = build_native_proxy(node, &mut used_names) {
                if is_auto {
                    let mut cand = node.to_protocol_candidate();
                    cand.name = rp.name.clone();
                    rp.auto_candidate = Some(cand);
                }
                out.push(rp);
            }
        }
        return (out, false);
    }

    let Some(topo) = topology else {
        return (Vec::new(), false);
    };
    let mut exits: Vec<_> = topo.visible_exits.iter().collect();
    exits.sort_by(|a, b| {
        compare_node_names(&a.name, &b.name).then_with(|| a.node_id.cmp(&b.node_id))
    });

    let mut used_names: HashSet<String> = HashSet::new();
    let mut out = Vec::with_capacity(exits.len());
    for ex in exits {
        // Strip any leading `📍 ` so individual proxy leaves NEVER collide with `📍 <City>` groups.
        let base_raw = ex.name.trim().trim_start_matches("📍").trim();
        let mut candidate = if base_raw.is_empty() || is_reserved_proxy_name(base_raw) {
            format!("Exit {}", ex.node_id)
        } else {
            base_raw.to_string()
        };
        if !used_names.insert(candidate.clone()) {
            let short = if ex.node_id.len() > 6 {
                &ex.node_id[ex.node_id.len() - 6..]
            } else {
                ex.node_id.as_str()
            };
            candidate = format!("{candidate} ({short})");
            let mut idx = 2usize;
            while !used_names.insert(candidate.clone()) {
                candidate = format!("{} ({short}-{idx})", base_raw);
                idx += 1;
            }
        }
        out.push(RenderedProxy {
            name: candidate,
            region_code: ex.region_code.trim().to_ascii_uppercase(),
            region_label: ex.region_label.clone(),
            city: None,
            transport: RenderedProxyTransport::LegacyBridge {
                node_id: ex.node_id.clone(),
            },
            auto_candidate: None,
        });
    }
    let uses_legacy = !out.is_empty();
    (out, uses_legacy)
}

fn alnum_tokens(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase())
        .collect()
}

fn entry_matches_proxy(entry_name: &str, line_name: &str, proxy_name: &str) -> bool {
    let entry_l = entry_name.trim().to_ascii_lowercase();
    if entry_l.is_empty() {
        return false;
    }
    let line_l = line_name.trim().to_ascii_lowercase();
    let proxy_l = proxy_name.trim().to_ascii_lowercase();
    if !line_l.is_empty() && (line_l == entry_l || entry_l.contains(&line_l) || line_l.contains(&entry_l)) {
        return true;
    }
    if proxy_l.contains(&entry_l) {
        return true;
    }
    // Match trailing label token (e.g. `vps-tokyo-gen2` -> `gen2` matching `Tokyo(gen2)`).
    if let Some(last) = alnum_tokens(&entry_l).last()
        && last.len() >= 3
        && (line_l == *last || proxy_l.contains(&format!("({last})")))
    {
        return true;
    }
    false
}

/// Resolve the rendered Mihomo TCP outbound proxy name corresponding to the active Game Boost
/// pinned Exit node (`exit_node_id` / `active_exit_node` / `target_proxy` / `exit_region`).
///
/// Returns `(resolved_target, strict_pinned)` where `strict_pinned == true` whenever the user
/// explicitly pinned `exit_node_id` so missing pinned exits fail closed instead of silently
/// substituting the daily selector!
pub fn resolve_pinned_exit_outbound_name(
    topology: Option<&VpnTopologySnapshot>,
    subscription_profile: Option<&ResolvedSubscriptionProfile>,
    gb: &meshharbor_node_core::vpn_policy::GameBoostConfig,
    active_exit_node: Option<&str>,
    game_only_mode: bool,
) -> (Option<String>, bool) {
    let (proxies, _) = build_proxies(subscription_profile, topology);

    let preferred_entry_name: Option<String> = gb
        .primary_entry_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|eid| {
            topology.and_then(|topo| {
                topo.granted_entries
                    .iter()
                    .find(|e| e.node_id == eid || e.name.eq_ignore_ascii_case(eid))
                    .map(|e| e.name.clone())
            })
        });

    // Helper: pick the first candidate matching `preferred_entry_name` when available, else first.
    let pick_with_entry_affinity = |candidates: Vec<(&RenderedProxy, &str)>| -> Option<String> {
        if candidates.is_empty() {
            return None;
        }
        if let Some(ref entry_name) = preferred_entry_name
            && let Some((p, _)) = candidates
                .iter()
                .find(|(p, line)| entry_matches_proxy(entry_name, line, &p.name))
        {
            return Some(p.name.clone());
        }
        candidates.first().map(|(p, _)| p.name.clone())
    };

    let sub_nodes_slice: &[NormalizedProxyNode] = subscription_profile
        .filter(|s| s.allowed && !s.nodes.is_empty())
        .map(|s| s.nodes.as_slice())
        .unwrap_or(&[]);

    let match_node_id = |needle: &str| -> Option<String> {
        let want = needle.trim();
        if want.is_empty() {
            return None;
        }
        // 1. Direct match against rendered proxy name (case-insensitive)
        if let Some(p) = proxies.iter().find(|p| p.name.eq_ignore_ascii_case(want)) {
            return Some(p.name.clone());
        }
        // 2. Match against legacy bridge node_id
        if let Some(p) = proxies.iter().find(|p| {
            matches!(&p.transport, RenderedProxyTransport::LegacyBridge { node_id } if node_id == want)
        }) {
            return Some(p.name.clone());
        }
        // 3. Match against subscription node `name` or `exit_name` (preferring selected Entry)
        if !sub_nodes_slice.is_empty() {
            let mut cands: Vec<(&RenderedProxy, &str)> = Vec::new();
            for node in sub_nodes_slice {
                if node.name.eq_ignore_ascii_case(want)
                    || (!node.exit_name.trim().is_empty() && node.exit_name.eq_ignore_ascii_case(want))
                {
                    if let Some(p) = proxies
                        .iter()
                        .find(|p| p.name == node.name || p.name.starts_with(&node.name))
                    {
                        cands.push((p, node.line_name.as_str()));
                    }
                }
            }
            if let Some(chosen) = pick_with_entry_affinity(cands) {
                return Some(chosen);
            }
        }
        // 4. Match against topology visible_exit name/node_id -> rendered proxy name
        //    Handles real production Entry×City subscription cell names like `Tokyo(po0-gz)`
        //    whose `exit_name` is `Tokyo(Home)` / `city` is `Tokyo` / `country` is `JP`.
        if let Some(topo) = topology
            && let Some(ex) = topo
                .visible_exits
                .iter()
                .find(|e| e.node_id == want || e.name.eq_ignore_ascii_case(want))
        {
            let cleaned = ex.name.trim().trim_start_matches('📍').trim();
            let cleaned_l = cleaned.to_ascii_lowercase();
            let ex_tokens = alnum_tokens(cleaned);

            // 4a. Exact token-normalized match on subscription `exit_name` (e.g. `Tokyo(Home)` == `tokyo-home`)
            if !sub_nodes_slice.is_empty() && !ex_tokens.is_empty() {
                let mut exact_exit: Vec<(&RenderedProxy, &str)> = Vec::new();
                for node in sub_nodes_slice {
                    if !node.exit_name.trim().is_empty()
                        && alnum_tokens(&node.exit_name) == ex_tokens
                        && let Some(p) = proxies
                            .iter()
                            .find(|p| p.name == node.name || p.name.starts_with(&node.name))
                    {
                        exact_exit.push((p, node.line_name.as_str()));
                    }
                }
                if let Some(chosen) = pick_with_entry_affinity(exact_exit) {
                    return Some(chosen);
                }
            }

            // 4b. Direct/substring match on rendered proxy name
            let mut direct_name: Vec<(&RenderedProxy, &str)> = Vec::new();
            for p in &proxies {
                let pl = p.name.to_ascii_lowercase();
                if pl == cleaned_l || (!cleaned_l.is_empty() && pl.contains(&cleaned_l)) {
                    let line = sub_nodes_slice
                        .iter()
                        .find(|n| p.name == n.name || p.name.starts_with(&n.name))
                        .map(|n| n.line_name.as_str())
                        .unwrap_or("");
                    direct_name.push((p, line));
                }
            }
            if let Some(chosen) = pick_with_entry_affinity(direct_name) {
                return Some(chosen);
            }

            // 4c. City token match against subscription nodes (e.g. `houston-meteor` -> `Houston(...)`,
            //     `hyonix-sydney` -> `Sydney(...)`, `tokyo-home` -> `Tokyo(...)`)
            if !sub_nodes_slice.is_empty() && !ex_tokens.is_empty() {
                let mut city_match: Vec<(&RenderedProxy, &str)> = Vec::new();
                for node in sub_nodes_slice {
                    let city_tokens = alnum_tokens(&node.city);
                    let city_hits = !city_tokens.is_empty()
                        && (city_tokens.iter().all(|ct| ex_tokens.iter().any(|et| et == ct))
                            || (city_tokens.len() >= 2
                                && ex_tokens.iter().any(|et| {
                                    let abbr: String = city_tokens
                                        .iter()
                                        .filter_map(|t| t.chars().next())
                                        .collect();
                                    et == &abbr
                                })));
                    if city_hits
                        && let Some(p) = proxies
                            .iter()
                            .find(|p| p.name == node.name || p.name.starts_with(&node.name))
                    {
                        city_match.push((p, node.line_name.as_str()));
                    }
                }
                if let Some(chosen) = pick_with_entry_affinity(city_match) {
                    return Some(chosen);
                }
            }

            // 4d. Exact region/country code match for granted topology exit (e.g. `legend-sg` -> SG, `ruvds-fra` -> DE)
            let ex_rc = ex.region_code.trim().to_ascii_uppercase();
            if !ex_rc.is_empty() {
                let mut rc_match: Vec<(&RenderedProxy, &str)> = Vec::new();
                for p in &proxies {
                    if p.region_code.eq_ignore_ascii_case(&ex_rc) {
                        let line = sub_nodes_slice
                            .iter()
                            .find(|n| p.name == n.name || p.name.starts_with(&n.name))
                            .map(|n| n.line_name.as_str())
                            .unwrap_or("");
                        rc_match.push((p, line));
                    }
                }
                if let Some(chosen) = pick_with_entry_affinity(rc_match) {
                    return Some(chosen);
                }
            }
        }
        None
    };

    // Priority 1: Explicit user-pinned `exit_node_id` (STRICT — never silently substitute daily group!)
    if let Some(ref eid) = gb.exit_node_id
        && !eid.trim().is_empty()
    {
        if let Some(found) = match_node_id(eid) {
            return (Some(found), true);
        }
        return (Some(eid.trim().to_string()), true);
    }

    // Priority 2: Explicit user `target_proxy` (unless reserved/hidden)
    let tp = gb.target_proxy.as_deref().unwrap_or("").trim();
    if !tp.is_empty() && !is_reserved_proxy_name(tp) {
        if let Some(found) = match_node_id(tp) {
            return (Some(found), false);
        }
        if !game_only_mode {
            return (Some(tp.to_string()), false);
        }
    }

    // Priority 3: Active runtime-selected game exit node (matches UDP Exit!)
    if let Some(active) = active_exit_node
        && let Some(found) = match_node_id(active)
    {
        return (Some(found), false);
    }

    // Priority 4: Region-matched proxy (always needed in `game_only_mode` where no daily groups exist)
    let region = gb.exit_region.trim().to_ascii_uppercase();
    if !region.is_empty() && region != "AUTO" {
        if let Some(p) = proxies.iter().find(|p| p.region_code == region) {
            return (Some(p.name.clone()), false);
        }
    }
    if game_only_mode {
        if let Some(first) = proxies.first() {
            return (Some(first.name.clone()), false);
        }
    }
    (None, false)
}

fn build_native_proxy(
    node: &NormalizedProxyNode,
    used_names: &mut HashSet<String>,
) -> Option<RenderedProxy> {
    let server = node.server.trim();
    if server.is_empty() || node.port == 0 {
        return None;
    }
    let base_raw = node.name.trim().trim_start_matches("📍").trim();
    let mut candidate = if base_raw.is_empty() || is_reserved_proxy_name(base_raw) {
        format!("{server}:{}", node.port)
    } else {
        base_raw.to_string()
    };
    if !used_names.insert(candidate.clone()) {
        let mut idx = 2usize;
        loop {
            let next = format!("{candidate} #{idx}");
            if used_names.insert(next.clone()) {
                candidate = next;
                break;
            }
            idx += 1;
        }
    }
    let region_code = if !node.country.trim().is_empty() {
        node.country.trim().to_ascii_uppercase()
    } else {
        node.region.trim().to_ascii_uppercase()
    };
    let city = (!node.city.trim().is_empty()).then(|| node.city.trim().to_string());
    Some(RenderedProxy {
        name: candidate,
        region_code,
        region_label: None,
        city,
        transport: RenderedProxyTransport::Native {
            server: server.to_string(),
            port: node.port,
            protocol: node.protocol.clone(),
        },
        auto_candidate: None,
    })
}

fn push_unique(vec: &mut Vec<String>, item: impl Into<String>) {
    let s = item.into();
    if !s.is_empty() && !vec.iter().any(|x| x == &s) {
        vec.push(s);
    }
}

fn default_tls_fallback_value() -> serde_json::Value {
    serde_json::json!({
        "enable": true,
        "hedge-base": "500ms",
        "max-hedges-per-source": 32,
        "max-hedges-in-flight": 128,
        "family-affinity-ttl": "10m",
        "max-family-affinities": 256,
        "profiles": {
            GROUP_FINAL: {
                "mode": "direct-race-proxies"
            }
        }
    })
}

/// Sanitize `tls-fallback` so it is ALWAYS restricted strictly to `🐟 漏网之鱼`
/// with `mode` unconditionally forced to `"direct-race-proxies"` (NEVER applied
/// to named service groups and NEVER left with a missing/malformed/alternate mode).
fn sanitize_tls_fallback(raw: Option<&serde_json::Value>) -> serde_json::Value {
    let mut base = match raw.and_then(|v| v.as_object()) {
        Some(obj) => obj.clone(),
        None => return default_tls_fallback_value(),
    };
    base.insert("enable".to_string(), serde_json::Value::Bool(true));

    let mut final_profile = base
        .get("profiles")
        .and_then(|p| p.as_object())
        .and_then(|pm| pm.get(GROUP_FINAL))
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    final_profile.insert(
        "mode".to_string(),
        serde_json::Value::String("direct-race-proxies".to_string()),
    );

    let mut clean_profiles = serde_json::Map::new();
    clean_profiles.insert(
        GROUP_FINAL.to_string(),
        serde_json::Value::Object(final_profile),
    );
    base.insert(
        "profiles".to_string(),
        serde_json::Value::Object(clean_profiles),
    );
    serde_json::Value::Object(base)
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        if trimmed.starts_with('"')
            && let Ok(parsed) = serde_json::from_str::<String>(trimmed)
        {
            return parsed;
        }
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    trimmed.to_string()
}

fn split_yaml_mapping_line(trimmed: &str) -> Option<(String, &str)> {
    // Handle double-quoted key `"key": val` or single-quoted `'key': val` or bare `key: val`.
    if trimmed.starts_with('"') {
        let mut escaped = false;
        for (idx, ch) in trimmed.char_indices().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '"' {
                let rest = trimmed[idx + 1..].trim_start();
                let val = rest.strip_prefix(':')?.trim();
                return Some((unquote_yaml_scalar(&trimmed[..=idx]), val));
            }
        }
        return None;
    }
    if trimmed.starts_with('\'') {
        let end = trimmed[1..].find('\'')? + 1;
        let rest = trimmed[end + 1..].trim_start();
        let val = rest.strip_prefix(':')?.trim();
        return Some((unquote_yaml_scalar(&trimmed[..=end]), val));
    }
    let (k, v) = trimmed.split_once(':')?;
    Some((k.trim().to_string(), v.trim()))
}

/// Strictly verify the `tls-fallback` invariant on a rendered Mihomo YAML config
/// (zero `serde_yaml` dependency, fail-closed):
/// - When `smart_routing_enabled == true`:
///   - Top-level `tls-fallback:` block MUST exist with `enable: true`
///   - `profiles:` MUST contain **EXACTLY ONE** profile: `"🐟 漏网之鱼"` (`GROUP_FINAL`)
///   - That profile MUST have `mode: direct-race-proxies`
///   - Any stray profile (e.g., `"🧭 国内优先"`, `"OpenAI · ChatGPT"`, etc.) is REJECTED!
/// - When `smart_routing_enabled == false`:
///   - Top-level `tls-fallback:` MUST NOT be enabled/present.
pub fn verify_tls_fallback_invariant(yaml: &str, smart_routing_enabled: bool) -> Result<(), String> {
    let mut in_tls_fallback = false;
    let mut saw_tls_fallback = false;
    let mut enable_val: Option<String> = None;
    let mut lvl1_indent: Option<usize> = None;
    let mut in_profiles = false;
    let mut profile_indent: Option<usize> = None;
    let mut current_profile: Option<String> = None;
    let mut profiles: BTreeMap<String, Option<String>> = BTreeMap::new();

    for raw_line in yaml.lines() {
        let line_no_cr = raw_line.trim_end_matches('\r');
        let trimmed = line_no_cr.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line_no_cr.len() - line_no_cr.trim_start_matches(' ').len();

        if indent == 0 {
            if let Some((key, val)) = split_yaml_mapping_line(trimmed) {
                if key == "tls-fallback" {
                    if saw_tls_fallback {
                        return Err("duplicate top-level `tls-fallback` section in YAML".into());
                    }
                    saw_tls_fallback = true;
                    in_tls_fallback = true;
                    in_profiles = false;
                    lvl1_indent = None;
                    profile_indent = None;
                    current_profile = None;
                    if !val.is_empty() && val != "{}" {
                        return Err(format!("malformed inline `tls-fallback` value: {val}"));
                    }
                    continue;
                } else if in_tls_fallback {
                    in_tls_fallback = false;
                    in_profiles = false;
                    current_profile = None;
                }
            } else if in_tls_fallback {
                in_tls_fallback = false;
                in_profiles = false;
                current_profile = None;
            }
            continue;
        }

        if !in_tls_fallback {
            continue;
        }

        let base_lvl1 = *lvl1_indent.get_or_insert(indent);
        if indent == base_lvl1 {
            in_profiles = false;
            profile_indent = None;
            current_profile = None;
            if let Some((key, val)) = split_yaml_mapping_line(trimmed) {
                match key.as_str() {
                    "enable" => enable_val = Some(unquote_yaml_scalar(val)),
                    "profiles" => {
                        in_profiles = true;
                        if val == "{}" {
                            in_profiles = false;
                        }
                    }
                    _ => {}
                }
            }
            continue;
        }

        if in_profiles && indent > base_lvl1 {
            let p_indent = *profile_indent.get_or_insert(indent);
            if indent == p_indent {
                current_profile = None;
                if let Some((prof_name, val)) = split_yaml_mapping_line(trimmed) {
                    if profiles.contains_key(&prof_name) {
                        return Err(format!("duplicate `tls-fallback` profile `{prof_name}`"));
                    }
                    profiles.insert(prof_name.clone(), None);
                    if val.is_empty() {
                        current_profile = Some(prof_name);
                    }
                }
            } else if indent > p_indent
                && let Some(ref prof_name) = current_profile
                && let Some((k, v)) = split_yaml_mapping_line(trimmed)
                && k == "mode"
            {
                profiles.insert(prof_name.clone(), Some(unquote_yaml_scalar(v)));
            }
        }
    }

    if !smart_routing_enabled {
        if saw_tls_fallback {
            return Err("unexpected `tls-fallback` block when smart routing is disabled".into());
        }
        return Ok(());
    }

    if !saw_tls_fallback {
        return Err("missing required `tls-fallback` block for smart routing".into());
    }
    if enable_val.as_deref() != Some("true") {
        return Err(format!(
            "`tls-fallback.enable` must be true, got {:?}",
            enable_val
        ));
    }
    if profiles.is_empty() {
        return Err("`tls-fallback.profiles` is empty; expected exactly `🐟 漏网之鱼`".into());
    }
    let stray: Vec<&str> = profiles
        .keys()
        .map(String::as_str)
        .filter(|k| *k != GROUP_FINAL)
        .collect();
    if !stray.is_empty() || profiles.len() != 1 {
        return Err(format!(
            "`tls-fallback.profiles` must contain ONLY `{GROUP_FINAL}`, found stray profile(s): {stray:?}"
        ));
    }
    let mode = profiles.get(GROUP_FINAL).and_then(|v| v.as_deref());
    if mode != Some("direct-race-proxies") {
        return Err(format!(
            "`tls-fallback.profiles[{GROUP_FINAL}].mode` must be `direct-race-proxies`, got {mode:?}"
        ));
    }
    Ok(())
}

/// Check that parentheses in a Mihomo logical rule (`AND,((...),(NETWORK,UDP)),<target>`)
/// are strictly balanced and have valid top-level structure.
fn is_valid_mihomo_and_rule(rule: &str) -> Option<&str> {
    let trimmed = rule.trim();
    let rest = trimmed.strip_prefix("AND,")?;
    let mut depth = 0i32;
    let mut split_idx = None;
    for (i, ch) in rest.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            ',' if depth == 0 => {
                if split_idx.is_some() {
                    return None;
                }
                split_idx = Some(i);
            }
            _ => {}
        }
    }
    if depth != 0 {
        return None;
    }
    let idx = split_idx?;
    let cond = rest[..idx].trim();
    let target = rest[idx + 1..].trim();
    if !(cond.starts_with("((") && cond.ends_with("))")) || target.is_empty() {
        return None;
    }
    Some(target)
}

/// Preflight-validate a [`MihomoRenderedConfig`] before staging or applying it:
/// checks purpose-aware `tls-fallback` invariant, non-empty `proxy-groups`/`rules`,
/// mandatory mesh/control-plane safety bypasses, terminal `MATCH,` rule, unresolved strict
/// pinned Game Boost exit target, AND hidden `__mh_game_accel__` isolation & rule-ordering invariants.
pub fn preflight_validate_rendered_mihomo_yaml(
    rendered: &MihomoRenderedConfig,
    smart_routing_enabled: bool,
) -> Result<(), String> {
    let require_tls_fallback = smart_routing_enabled && !rendered.game_only_mode;
    verify_tls_fallback_invariant(&rendered.yaml, require_tls_fallback)?;

    if let Some(ref missing) = rendered.unresolved_pinned_game_target {
        return Err(format!(
            "pinned game TCP exit target '{missing}' is unavailable in compiled Mihomo targets"
        ));
    }

    // Hidden outbound MUST NEVER leak into user-facing proxy lists or proxy-groups.
    if rendered
        .proxy_names
        .iter()
        .any(|p| is_hidden_internal_outbound(p))
    {
        return Err(format!(
            "hidden internal outbound `{HIDDEN_GAME_ACCEL_OUTBOUND}` leaked into proxy_names"
        ));
    }
    if rendered
        .rendered_outbounds
        .iter()
        .any(|o| is_hidden_internal_outbound(&o.name))
    {
        return Err(format!(
            "hidden internal outbound `{HIDDEN_GAME_ACCEL_OUTBOUND}` leaked into rendered_outbounds"
        ));
    }
    if rendered.rendered_groups.iter().any(|g| {
        is_hidden_internal_outbound(&g.name)
            || g.proxies.iter().any(|m| is_hidden_internal_outbound(m))
    }) {
        return Err(format!(
            "hidden internal outbound `{HIDDEN_GAME_ACCEL_OUTBOUND}` leaked into rendered_groups"
        ));
    }

    if rendered.game_only_mode {
        if !rendered.group_names.is_empty() {
            return Err("GameOnly Mihomo config must not emit daily proxy-groups".into());
        }
        if rendered.effective_rules.last().map(String::as_str) != Some("MATCH,DIRECT") {
            return Err("GameOnly Mihomo config must end with terminal MATCH,DIRECT".into());
        }
    } else if rendered.group_names.is_empty() {
        return Err("rendered Mihomo config has zero proxy-groups".into());
    }
    if rendered.effective_rules.is_empty() {
        return Err("rendered Mihomo config has zero routing rules".into());
    }
    if !rendered
        .effective_rules
        .last()
        .is_some_and(|r| r.starts_with("MATCH,"))
    {
        return Err("rendered Mihomo config must end with a terminal MATCH rule".into());
    }
    if !rendered
        .effective_rules
        .iter()
        .any(|r| r.contains("100.64.0.0/10") && r.ends_with(",DIRECT,no-resolve"))
    {
        return Err("rendered Mihomo config missing mandatory 100.64.0.0/10 overlay bypass".into());
    }

    // Validate any rule referencing `__mh_game_accel__` and confirm hidden proxy exists in `proxies:`.
    let mut references_hidden_game_accel = false;
    let mut first_game_udp_idx: Option<usize> = None;
    let mut last_bulk_cdn_direct_idx: Option<usize> = None;
    for (idx, rule) in rendered.effective_rules.iter().enumerate() {
        if rule.starts_with("AND,") {
            let Some(target) = is_valid_mihomo_and_rule(rule) else {
                return Err(format!("malformed Mihomo AND rule in rendered config: `{rule}`"));
            };
            if is_hidden_internal_outbound(target) {
                references_hidden_game_accel = true;
                first_game_udp_idx.get_or_insert(idx);
            }
        } else if rule
            .rsplit(',')
            .next()
            .is_some_and(is_hidden_internal_outbound)
        {
            references_hidden_game_accel = true;
            first_game_udp_idx.get_or_insert(idx);
        }
        if rule.starts_with("DOMAIN-SUFFIX,")
            && rule.ends_with(",DIRECT")
            && super::game_boost::COEXIST_BULK_CDN_BYPASS_DOMAINS
                .iter()
                .any(|d| rule == &format!("DOMAIN-SUFFIX,{d},DIRECT"))
        {
            last_bulk_cdn_direct_idx = Some(idx);
        }
    }
    if references_hidden_game_accel {
        let proxy_decl = format!("  - name: \"{HIDDEN_GAME_ACCEL_OUTBOUND}\"\n    type: socks5\n");
        if !rendered.hidden_game_accel_emitted || !rendered.yaml.contains(&proxy_decl) {
            return Err(format!(
                "rendered rules reference `{HIDDEN_GAME_ACCEL_OUTBOUND}` but hidden socks5 proxy is absent from `proxies:`"
            ));
        }
        if let (Some(cdn_idx), Some(udp_idx)) = (last_bulk_cdn_direct_idx, first_game_udp_idx)
            && cdn_idx > udp_idx
        {
            return Err(
                "Bulk CDN DIRECT bypass rules must precede Game Boost UDP acceleration rules"
                    .into(),
            );
        }
    }

    Ok(())
}

/// Single shared compilation + invariant verification entrypoint used by BOTH
/// `preflight_validate_gateway_config()` and `try_reconcile_mihomo_locked()`.
///
/// Enforces: `sanitize_tls_fallback()` -> `verify_tls_fallback_invariant()` ->
/// mandatory mesh/control-plane bypasses & terminal `MATCH` rule.
pub fn compile_candidate(input: &MihomoConfigInput<'_>) -> Result<MihomoRenderedConfig, String> {
    compile_candidate_with_options(input, None, None, None)
}

/// [`compile_candidate`] with optional persisted advanced tuning settings,
/// global (`__global__`) override, and per-profile declarative overrides
/// (`prepend/append` proxies, groups, rules).
///
/// Strictly enforces `verify_tls_fallback_invariant()` AFTER all overrides are composed.
pub fn compile_candidate_with_options(
    input: &MihomoConfigInput<'_>,
    tuning: Option<&AdvancedVpnSettings>,
    global_override: Option<&ParsedProfileOverride>,
    profile_override: Option<&ParsedProfileOverride>,
) -> Result<MihomoRenderedConfig, String> {
    compile_candidate_with_game_boost(input, tuning, global_override, profile_override, None)
}

/// [`compile_candidate_with_options`] with explicit Game Boost Mihomo tuning
/// (`tun.mtu: 1360` and `sniffer.skip-dst-address` exclusions for configured Game Boost CIDRs).
pub fn compile_candidate_with_game_boost(
    input: &MihomoConfigInput<'_>,
    tuning: Option<&AdvancedVpnSettings>,
    global_override: Option<&ParsedProfileOverride>,
    profile_override: Option<&ParsedProfileOverride>,
    game_boost: Option<&GameBoostMihomoTuning>,
) -> Result<MihomoRenderedConfig, String> {
    let preset_trim = input.template_preset.trim();
    let smart_routing_enabled = !(preset_trim.eq_ignore_ascii_case(NONE_TEMPLATE_ID)
        || preset_trim.eq_ignore_ascii_case("minimal")
        || preset_trim.eq_ignore_ascii_case("single"));
    let rendered = render_mihomo_config_with_game_boost(
        input,
        tuning,
        global_override,
        profile_override,
        game_boost,
    );
    preflight_validate_rendered_mihomo_yaml(&rendered, smart_routing_enabled)?;
    Ok(rendered)
}

/// Return `true` if `target` is an ordinary non-game split-tunneling action (`DIRECT`, `PROXY`,
/// `REJECT`, or blank) that MUST NOT trigger Game Boost MTU/sniffer tuning (`P1-R6-08`).
fn is_ordinary_non_game_rule_target(target: &str) -> bool {
    let t = target.trim();
    t.is_empty()
        || t.eq_ignore_ascii_case("DIRECT")
        || t.eq_ignore_ascii_case("REJECT")
        || t.eq_ignore_ascii_case("PROXY")
}

/// Infer active Game Boost tuning from `__global__` override prepend-rules when no explicit
/// [`GameBoostMihomoTuning`] struct was supplied by the caller.
///
/// P1-R6-08: NEVER treats preset process names (or IP-CIDR rules) as active Game Boost when
/// their rule target is an ordinary non-game destination (`DIRECT`, `PROXY`, `REJECT`).
/// Only triggers on actual game-boost proxy/region destinations (e.g. `🎮 游戏加速`,
/// `🇭🇰 香港节点`, `🇯🇵 日本节点`, `🚀 节点选择`, or dedicated game exit/entry group).
fn infer_game_boost_tuning_from_override(
    global_override: Option<&ParsedProfileOverride>,
) -> Option<GameBoostMihomoTuning> {
    let ov = global_override?;
    if ov.prepend_rules.is_empty() {
        return None;
    }
    let mut has_game_signal = false;
    let mut cidrs = Vec::new();
    for raw in &ov.prepend_rules {
        let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
        if parts.len() < 3 {
            continue;
        }
        let kind = parts[0].to_ascii_uppercase();
        let target = parts[2];
        if is_ordinary_non_game_rule_target(target) {
            continue;
        }
        if kind == "PROCESS-NAME" {
            has_game_signal = true;
        } else if (kind == "IP-CIDR" || kind == "IP-CIDR6")
            && let Some((canon, _)) =
                meshharbor_node_core::route_planner::canonicalize_cidr(parts[1])
            && !cidrs.iter().any(|c: &String| c.eq_ignore_ascii_case(&canon))
        {
            cidrs.push(canon);
            has_game_signal = true;
        }
    }
    has_game_signal.then_some(GameBoostMihomoTuning {
        enabled: true,
        cidrs,
        ..Default::default()
    })
}

/// Select the Mihomo TUN packet stack for a gateway mode:
/// - Desktop/server `tun`: `mixed` (native OS TCP stack + userspace UDP = 2x+ higher throughput)
/// - OpenWrt `router_mix`: `system` (valid Mihomo stack for OpenWrt/Linux `utun`+`MARK` mode)
pub fn tun_stack_for_gateway_mode(gateway_mode: &str) -> &'static str {
    if gateway_mode.eq_ignore_ascii_case("router_mix") {
        "system"
    } else {
        "mixed"
    }
}

fn build_tun_exclude_cidrs(
    topology: Option<&VpnTopologySnapshot>,
    subscription_profile: Option<&ResolvedSubscriptionProfile>,
    overrides: &[Option<&ParsedProfileOverride>],
    extra_exclude_ips: &[String],
    preserve_ipv6_fake_ip_fc00_16: bool,
) -> Vec<String> {
    use meshharbor_node_core::route_planner::{RoutePlanner, RoutePlannerInput};

    let mut input = RoutePlannerInput {
        assigned_overlay_cidrs: Vec::new(),
        isp_wan_cidrs: Vec::new(),
        relay_endpoint_ips: Vec::new(),
        control_plane_ips: Vec::new(),
        dns_bootstrap_ips: vec![
            "223.5.5.5".parse().expect("valid IPv4"),
            "119.29.29.29".parse().expect("valid IPv4"),
        ],
        extra_lan_exclusions: vec![
            "fd72:6f6f:6d6c::/48".to_string(),
            "10.0.0.0/8".to_string(),
            "172.16.0.0/12".to_string(),
            "192.168.0.0/16".to_string(),
        ],
        ipv6_enabled: true,
        preserve_ipv6_fake_ip_fc00_16,
    };

    let mut push_endpoint = |raw: &str, to_control: bool| {
        let t = raw.trim();
        if t.is_empty() {
            return;
        }
        if t.contains('/') {
            input.extra_lan_exclusions.push(t.to_string());
        } else if let Ok(ip) = t.parse::<IpAddr>() {
            if to_control {
                input.control_plane_ips.push(ip);
            } else {
                input.relay_endpoint_ips.push(ip);
            }
        }
    };

    if let Some(topo) = topology {
        for ip in &topo.transport_bypass_ips {
            push_endpoint(ip, true);
        }
        for cidr in &topo.mesh_subnet_cidrs {
            let trimmed = cidr.trim();
            if !trimmed.is_empty() {
                input.assigned_overlay_cidrs.push(trimmed.to_string());
            }
        }
        for entry in &topo.granted_entries {
            let ov = entry.overlay_ip.trim();
            if !ov.is_empty() {
                input.assigned_overlay_cidrs.push(ov.to_string());
            }
            for ep in &entry.endpoints {
                push_endpoint(&ep.host, false);
            }
        }
        for exit in &topo.visible_exits {
            let ov = exit.overlay_ip.trim();
            if !ov.is_empty() {
                input.assigned_overlay_cidrs.push(ov.to_string());
            }
            for ep in &exit.direct_endpoints {
                push_endpoint(&ep.host, false);
            }
        }
    }
    if let Some(sub) = subscription_profile {
        for node in &sub.nodes {
            push_endpoint(&node.server, false);
        }
    }
    for ov in overrides.iter().flatten() {
        for node in ov.prepend_proxies.iter().chain(ov.append_proxies.iter()) {
            push_endpoint(&node.server, false);
        }
    }
    for ip in extra_exclude_ips {
        push_endpoint(ip, false);
    }

    RoutePlanner::plan(&input).combined_cidrs()
}

fn build_fake_ip_filters(
    topology: Option<&VpnTopologySnapshot>,
    subscription_profile: Option<&ResolvedSubscriptionProfile>,
    overrides: &[Option<&ParsedProfileOverride>],
    user_extra_filters: Option<&[String]>,
) -> Vec<String> {
    let mut filters = vec![
        "+.itachi.fans".to_string(),
        "*.lan".to_string(),
        "*.local".to_string(),
        "*.mh.internal".to_string(),
        "+.msftconnecttest.com".to_string(),
        "+.msftncsi.com".to_string(),
        "localhost.ptlogin2.qq.com".to_string(),
        "localhost.sec.qq.com".to_string(),
        "localhost.work.weixin.qq.com".to_string(),
        // NTP time sync
        "time.*.com".to_string(),
        "time.*.gov".to_string(),
        "time.*.edu.cn".to_string(),
        "time.*.apple.com".to_string(),
        "ntp.*.com".to_string(),
        "*.ntp.org".to_string(),
        "*.ntp.org.cn".to_string(),
        "+.pool.ntp.org".to_string(),
        // STUN / TURN NAT traversal
        "stun.*".to_string(),
        "stun.*.*".to_string(),
        "turn.rtcp.on.epicgames.com".to_string(),
        // Console & Steam connectivity checks
        "+.srv.nintendo.net".to_string(),
        "+.stun.playstation.net".to_string(),
        "xbox.*.microsoft.com".to_string(),
        "+.xboxlive.com".to_string(),
        "+.battlenet.com.cn".to_string(),
        "steamconnecttest.com".to_string(),
        "+.steamserver.net".to_string(),
    ];
    let mut push_host = |raw: &str| {
        let h = raw.trim().to_ascii_lowercase();
        if h.is_empty()
            || h.parse::<IpAddr>().is_ok()
            || h == "itachi.fans"
            || h.ends_with(".itachi.fans")
        {
            return;
        }
        let pat = format!("+.{h}");
        if !filters.iter().any(|f| f.eq_ignore_ascii_case(&pat)) {
            filters.push(pat);
        }
    };
    if let Some(topo) = topology {
        for host in &topo.control_plane_hosts {
            push_host(host);
        }
    }
    if let Some(sub) = subscription_profile {
        for node in &sub.nodes {
            push_host(&node.server);
        }
    }
    for ov in overrides.iter().flatten() {
        for node in ov.prepend_proxies.iter().chain(ov.append_proxies.iter()) {
            push_host(&node.server);
        }
    }
    drop(push_host);
    for ov in overrides.iter().flatten() {
        for pat in &ov.dns.fake_ip_filter {
            let trimmed = pat.trim();
            if !trimmed.is_empty()
                && !filters.iter().any(|f| f.eq_ignore_ascii_case(trimmed))
            {
                filters.push(trimmed.to_string());
            }
        }
    }
    if let Some(extra) = user_extra_filters {
        for raw in extra {
            let trimmed = raw.trim();
            if !trimmed.is_empty()
                && !filters.iter().any(|f| f.eq_ignore_ascii_case(trimmed))
            {
                filters.push(trimmed.to_string());
            }
        }
    }
    filters
}

/// Resolve the proxy group appended as `#<group>` to DNS fallback DoH URLs AFTER
/// all proxy and group overrides have been composed and validated:
/// - Priority 1: `GROUP_AUTO_SELECT` (`♻️ 自动选择`) ONLY when it exists in `groups`
///   and EVERY member in its `proxies` is a real proxy leaf (never `DIRECT`/`REJECT`/empty/group).
/// - Priority 2: `GROUP_NODE_SELECT` (`🚀 节点选择`) when it exists in `groups` and
///   contains at least one real proxy leaf.
/// - Priority 3: `None` (keep fallback URLs bare).
fn resolve_dns_fallback_proxy_group<'a>(
    groups: &'a [RenderedGroup],
    proxy_names_set: &HashSet<String>,
) -> Option<&'a str> {
    if proxy_names_set.is_empty() {
        return None;
    }
    if let Some(auto_g) = groups.iter().find(|g| g.name == GROUP_AUTO_SELECT)
        && !auto_g.proxies.is_empty()
        && auto_g
            .proxies
            .iter()
            .all(|m| proxy_names_set.contains(m.as_str()))
    {
        return Some(auto_g.name.as_str());
    }
    if let Some(sel_g) = groups.iter().find(|g| g.name == GROUP_NODE_SELECT)
        && sel_g
            .proxies
            .iter()
            .any(|m| proxy_names_set.contains(m.as_str()))
    {
        return Some(sel_g.name.as_str());
    }
    None
}

/// Remove any cycle edges across policy groups using DFS, guaranteeing a strict DAG
/// and ensuring every group retains at least one valid member (`DIRECT` fallback if needed).
fn enforce_acyclic_valid_groups(groups: &mut [RenderedGroup], proxy_names: &HashSet<String>) {
    let all_group_names: HashSet<String> = groups.iter().map(|g| g.name.clone()).collect();
    let is_valid = |member: &str, self_name: &str| -> bool {
        if member == self_name {
            return false;
        }
        is_reserved_builtin(member)
            || proxy_names.contains(member)
            || all_group_names.contains(member)
    };

    for g in groups.iter_mut() {
        let name = g.name.clone();
        let mut seen = HashSet::new();
        g.proxies
            .retain(|m| is_valid(m, &name) && seen.insert(m.clone()));
    }

    // Break any multi-hop cycle via DFS reachability check before finalizing adjacency.
    let mut adjacency: HashMap<String, Vec<String>> = HashMap::with_capacity(groups.len());
    for g in groups.iter_mut() {
        let g_name = g.name.clone();
        let mut safe_members = Vec::with_capacity(g.proxies.len());
        for m in &g.proxies {
            if all_group_names.contains(m) && reaches(&adjacency, m, &g_name) {
                continue;
            }
            safe_members.push(m.clone());
        }
        if safe_members.is_empty() {
            safe_members.push("DIRECT".to_string());
        }
        g.proxies = safe_members.clone();
        adjacency.insert(g_name, safe_members);
    }
}

fn reaches(adj: &HashMap<String, Vec<String>>, start: &str, target: &str) -> bool {
    let mut stack = vec![start];
    let mut visited = HashSet::new();
    while let Some(cur) = stack.pop() {
        if cur == target {
            return true;
        }
        if !visited.insert(cur) {
            continue;
        }
        if let Some(neighbors) = adj.get(cur) {
            for n in neighbors {
                stack.push(n.as_str());
            }
        }
    }
    false
}

/// Translate one rule string into 0..N Mihomo-compatible rules:
/// - Converts `DOMAIN-GLOB` -> `DOMAIN-WILDCARD` (expanding `+.foo` to bare + `*.foo`)
/// - Maps `GEOSITE` -> `RULE-SET` when a pinned provider exists in `available_providers`
/// - Rewrites targets not in `valid_targets` to `fallback_target`
fn translate_rule_for_mihomo(
    raw: &str,
    valid_targets: &HashSet<String>,
    available_providers: &HashSet<String>,
    fallback_target: &str,
    adblock_enabled: bool,
    cn_bypass: bool,
    is_single_mode: bool,
    is_custom_rule: bool,
) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Vec::new();
    }
    // Paren-depth-aware top-level comma split so compound `AND`/`OR`/`NOT` rules
    // (e.g. `AND,((NETWORK,UDP),(SRC-PORT,43648-44415)),DIRECT` and
    // `AND,((PROCESS-NAME,cs2.exe),(NETWORK,UDP)),__mh_game_accel__`) keep their predicate intact.
    let Ok(parts) = meshharbor_vpn_core::router_lan_policy::split_top_level_rule_parts(trimmed)
    else {
        return Vec::new();
    };
    if parts.len() < 2 {
        return Vec::new();
    }
    let kind = parts[0].to_ascii_uppercase();
    if kind == "MATCH" || kind == "FINAL" {
        if parts.len() != 2 || parts[1].is_empty() {
            return Vec::new();
        }
        let norm_target = normalize_group_name(parts[1]);
        let target = if is_single_mode && norm_target == GROUP_DOMESTIC {
            if cn_bypass { "DIRECT" } else { fallback_target }
        } else if is_single_mode && norm_target == GROUP_FINAL {
            fallback_target
        } else {
            resolve_rule_target(&norm_target, valid_targets, fallback_target)
        };
        return vec![format!("MATCH,{target}")];
    }
    if parts.len() < 3 {
        return Vec::new();
    }

    let val = parts[1];
    let norm_target = normalize_group_name(parts[2]);
    let raw_target = norm_target.as_str();
    let no_resolve = parts
        .get(3..)
        .is_some_and(|rest| rest.iter().any(|p| p.eq_ignore_ascii_case("no-resolve")));

    // Filter adblock rules cleanly on template rules when adblock is disabled;
    // NEVER strip explicit user-supplied custom rules targeting `REJECT`.
    if !is_custom_rule
        && !adblock_enabled
        && (raw_target == GROUP_ADBLOCK || raw_target.eq_ignore_ascii_case("REJECT"))
    {
        return Vec::new();
    }

    // In Single mode without CN bypass, drop CN direct rules cleanly.
    if is_single_mode && !cn_bypass {
        let is_cn_rule = (kind == "GEOSITE" && val.eq_ignore_ascii_case("cn"))
            || (kind == "GEOIP" && val.eq_ignore_ascii_case("CN"));
        if is_cn_rule {
            return Vec::new();
        }
    }

    let target = if is_single_mode && raw_target == GROUP_DOMESTIC {
        if cn_bypass { "DIRECT" } else { fallback_target }
    } else if is_single_mode && raw_target == GROUP_FINAL {
        fallback_target
    } else {
        resolve_rule_target(raw_target, valid_targets, fallback_target)
    };

    match kind.as_str() {
        "DOMAIN-GLOB" => {
            if let Some(bare) = val.strip_prefix("+.") {
                if bare.is_empty() {
                    return Vec::new();
                }
                vec![
                    format!("DOMAIN-WILDCARD,{bare},{target}"),
                    format!("DOMAIN-WILDCARD,*.{bare},{target}"),
                ]
            } else {
                vec![format!("DOMAIN-WILDCARD,{val},{target}")]
            }
        }
        "GEOSITE" => {
            let cat = val.to_ascii_lowercase();
            let mut mapped = Vec::new();
            match cat.as_str() {
                "private" => {
                    if available_providers.contains("private") {
                        mapped.push(format!("RULE-SET,private,{target}"));
                    } else {
                        mapped.push(format!("GEOSITE,private,{target}"));
                    }
                }
                "category-ads-all" => {
                    if available_providers.contains("reject") {
                        mapped.push(format!("RULE-SET,reject,{target}"));
                    } else {
                        mapped.push(format!("GEOSITE,category-ads-all,{target}"));
                    }
                }
                "cn" => {
                    let mut used_rs = false;
                    if available_providers.contains("rs-cn") {
                        mapped.push(format!("RULE-SET,rs-cn,{target}"));
                        used_rs = true;
                    }
                    if available_providers.contains("direct") {
                        mapped.push(format!("RULE-SET,direct,{target}"));
                        used_rs = true;
                    }
                    if !used_rs {
                        mapped.push(format!("GEOSITE,cn,{target}"));
                    }
                }
                "proxy" => {
                    let mut used_rs = false;
                    if available_providers.contains("gfw") {
                        mapped.push(format!("RULE-SET,gfw,{target}"));
                        used_rs = true;
                    }
                    if available_providers.contains("proxy") {
                        mapped.push(format!("RULE-SET,proxy,{target}"));
                        used_rs = true;
                    }
                    if !used_rs {
                        mapped.push(format!("GEOSITE,proxy,{target}"));
                    }
                }
                other => {
                    let aff = format!("rs-affinity-{other}");
                    let rs = format!("rs-{other}");
                    if available_providers.contains(&aff) {
                        mapped.push(format!("RULE-SET,{aff},{target}"));
                    } else if available_providers.contains(&rs) {
                        mapped.push(format!("RULE-SET,{rs},{target}"));
                    } else if available_providers.contains(other) {
                        mapped.push(format!("RULE-SET,{other},{target}"));
                    } else {
                        mapped.push(format!("GEOSITE,{val},{target}"));
                    }
                }
            }
            mapped
        }
        "GEOIP" => {
            let mut mapped = Vec::new();
            if val.eq_ignore_ascii_case("CN") && available_providers.contains("cncidr") {
                if no_resolve {
                    mapped.push(format!("RULE-SET,cncidr,{target},no-resolve"));
                } else {
                    mapped.push(format!("RULE-SET,cncidr,{target}"));
                }
            }
            if no_resolve {
                mapped.push(format!("GEOIP,{val},{target},no-resolve"));
            } else {
                mapped.push(format!("GEOIP,{val},{target}"));
            }
            mapped
        }
        "RULE-SET" => {
            if available_providers.contains(val) {
                if no_resolve {
                    vec![format!("RULE-SET,{val},{target},no-resolve")]
                } else {
                    vec![format!("RULE-SET,{val},{target}")]
                }
            } else {
                Vec::new()
            }
        }
        "DOMAIN"
        | "DOMAIN-SUFFIX"
        | "DOMAIN-KEYWORD"
        | "DOMAIN-WILDCARD"
        | "DOMAIN-REGEX"
        | "PROCESS-NAME"
        | "PROCESS-PATH"
        | "DST-PORT"
        | "SRC-PORT"
        | "NETWORK"
        | "IN-TYPE"
        | "UID" => vec![format!("{kind},{val},{target}")],
        "AND" | "OR" | "NOT" => {
            if parts.len() != 3
                || val.is_empty()
                || meshharbor_vpn_core::router_lan_policy::validate_clash_rule_syntax(trimmed)
                    .is_err()
            {
                return Vec::new();
            }
            vec![format!("{kind},{val},{target}")]
        }
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" => {
            if no_resolve {
                vec![format!("{kind},{val},{target},no-resolve")]
            } else {
                vec![format!("{kind},{val},{target}")]
            }
        }
        _ => Vec::new(),
    }
}

fn resolve_rule_target<'a>(
    raw_target: &'a str,
    valid_targets: &HashSet<String>,
    fallback_target: &'a str,
) -> &'a str {
    if raw_target.eq_ignore_ascii_case("DIRECT") {
        "DIRECT"
    } else if raw_target.eq_ignore_ascii_case("REJECT") {
        "REJECT"
    } else if valid_targets.contains(raw_target) {
        raw_target
    } else {
        fallback_target
    }
}

/// Render a complete, self-consistent Mihomo (`itachi-tls-fallback`) `config.yaml`.
fn convert_override_group(g: &OverrideProxyGroup) -> RenderedGroup {
    let needs_url = matches!(g.kind, "url-test" | "fallback" | "load-balance");
    RenderedGroup {
        name: g.name.clone(),
        kind: g.kind,
        proxies: g.proxies.clone(),
        default_selected: None,
        url: g
            .url
            .clone()
            .or_else(|| needs_url.then(|| DEFAULT_TEST_URL.to_string())),
        interval: g.interval.or_else(|| needs_url.then_some(300)),
        tolerance: g
            .tolerance
            .or_else(|| (g.kind == "url-test").then_some(50)),
        strategy: g
            .strategy
            .clone()
            .or_else(|| (g.kind == "load-balance").then(|| "consistent-hashing".to_string())),
        lazy: g.lazy,
    }
}

pub fn render_mihomo_config(input: &MihomoConfigInput<'_>) -> MihomoRenderedConfig {
    render_mihomo_config_with_options(input, None, None, None)
}

pub fn render_mihomo_config_with_options(
    input: &MihomoConfigInput<'_>,
    tuning: Option<&AdvancedVpnSettings>,
    global_override: Option<&ParsedProfileOverride>,
    profile_override: Option<&ParsedProfileOverride>,
) -> MihomoRenderedConfig {
    render_mihomo_config_with_game_boost(input, tuning, global_override, profile_override, None)
}

/// Emit the daemon-managed hidden loopback SOCKS5-UDP proxy `__mh_game_accel__` into YAML `proxies:`.
fn emit_hidden_game_accel_proxy_yaml(yaml: &mut String, adapter: &GameBoostLoopbackAdapter) {
    yaml.push_str(&format!(
        "  - name: {}\n",
        yaml_str(HIDDEN_GAME_ACCEL_OUTBOUND)
    ));
    yaml.push_str("    type: socks5\n");
    yaml.push_str("    server: \"127.0.0.1\"\n");
    yaml.push_str(&format!("    port: {}\n", adapter.socks5_port));
    yaml.push_str(&format!("    username: {}\n", yaml_str(&adapter.username)));
    yaml.push_str(&format!("    password: {}\n", yaml_str(&adapter.password)));
    yaml.push_str("    udp: true\n");
}

/// Emit typed Game Boost coexistence / GameOnly rules in strict canonical order:
/// 1. Bulk CDN bypass -> `DIRECT` (0 FEC bytes)
/// 2. Selected processes/CIDRs AND UDP -> `__mh_game_accel__` (when adapter active)
/// 3. Selected processes/CIDRs TCP (or UDP+TCP fallback when adapter absent) -> pinned Exit
fn emit_typed_game_boost_rules(
    gb: &GameBoostMihomoTuning,
    tcp_target: Option<&str>,
    adapter_active: bool,
    push_rule: &mut dyn FnMut(String),
) {
    if !gb.enabled || !gb.has_selectors() {
        return;
    }
    // 1. Bulk CDN patch/download bypasses -> DIRECT (always first!)
    let cdn_domains: Vec<&str> = if gb.bulk_cdn_domains.is_empty() {
        super::game_boost::COEXIST_BULK_CDN_BYPASS_DOMAINS.to_vec()
    } else {
        gb.bulk_cdn_domains.iter().map(String::as_str).collect()
    };
    for dom in cdn_domains {
        let d = dom.trim().trim_start_matches('.');
        if !d.is_empty() && !d.chars().any(|c| c.is_control() || matches!(c, ',' | '(' | ')')) {
            push_rule(format!("DOMAIN-SUFFIX,{d},DIRECT"));
        }
    }

    // 2. Game UDP -> hidden loopback pure-Rust FEC accelerator (`__mh_game_accel__`)
    if adapter_active {
        for proc_name in &gb.processes {
            if super::game_boost::is_safe_mihomo_process_selector(proc_name) {
                push_rule(format!(
                    "AND,((PROCESS-NAME,{}),(NETWORK,UDP)),{HIDDEN_GAME_ACCEL_OUTBOUND}",
                    proc_name.trim()
                ));
            }
        }
        for cidr in &gb.cidrs {
            if let Some((canon, is_v6)) =
                meshharbor_node_core::route_planner::canonicalize_cidr(cidr)
            {
                let kind = if is_v6 { "IP-CIDR6" } else { "IP-CIDR" };
                push_rule(format!(
                    "AND,(({kind},{canon},no-resolve),(NETWORK,UDP)),{HIDDEN_GAME_ACCEL_OUTBOUND}"
                ));
            }
        }
    }

    // 3. Game TCP auth/lobby/matchmaking (and UDP fallback if adapter unavailable) -> pinned Exit
    if let Some(target) = tcp_target {
        for proc_name in &gb.processes {
            if super::game_boost::is_safe_mihomo_process_selector(proc_name) {
                push_rule(format!("PROCESS-NAME,{},{target}", proc_name.trim()));
            }
        }
        for cidr in &gb.cidrs {
            if let Some((canon, is_v6)) =
                meshharbor_node_core::route_planner::canonicalize_cidr(cidr)
            {
                let kind = if is_v6 { "IP-CIDR6" } else { "IP-CIDR" };
                push_rule(format!("{kind},{canon},{target},no-resolve"));
            }
        }
    }
}

/// Render minimal standalone `GameOnly` Mihomo TUN configuration (Daily VPN OFF + Game Boost ON):
/// safeguards, optional single pinned Exit TCP outbound, hidden `__mh_game_accel__` UDP outbound,
/// Bulk CDN DIRECT + Game UDP/TCP rules, split `redir-host` DNS (`nameserver: ["system"]` by
/// default — or user-configured `tuning.dns_nameservers` — plus any `global_override` `hosts:`
/// and `dns.nameserver-policy`, so corporate split-DNS, private LAN zones, and home-router
/// transparent proxies such as ShellCrash keep resolving seamlessly + encrypted IP-DoH
/// `nameserver-policy` / `proxy-server-nameserver` so active game domains and game proxy/relay
/// hosts ALWAYS resolve to real public IPs and enter `GameOnly` Wintun), RFC 5737 `192.0.2.1/30`
/// TUN address + `198.18.0.0/15` Fake-IP exclusion, `MATCH,DIRECT`, and ZERO daily proxy-groups,
/// subscription rules, App Rules, adblock, rule-providers, or `tls-fallback`.
fn render_game_only_mihomo_config(
    input: &MihomoConfigInput<'_>,
    tuning: Option<&AdvancedVpnSettings>,
    global_override: Option<&ParsedProfileOverride>,
    gb: &GameBoostMihomoTuning,
) -> MihomoRenderedConfig {
    let local_ifaces = local_os_interface_names();
    render_game_only_mihomo_config_with_iface_check(input, tuning, global_override, gb, &|name| {
        local_ifaces.contains(name)
    })
}

fn render_game_only_mihomo_config_with_iface_check(
    input: &MihomoConfigInput<'_>,
    tuning: Option<&AdvancedVpnSettings>,
    global_override: Option<&ParsedProfileOverride>,
    gb: &GameBoostMihomoTuning,
    iface_exists: &dyn Fn(&str) -> bool,
) -> MihomoRenderedConfig {
    let tun_ipv6 = ipv6_enabled(input.ipv6_policy);
    let dns_ipv6 = game_only_dns_ipv6_enabled(input.ipv6_policy);
    let (base_proxies, uses_legacy_bridge) =
        build_proxies(input.subscription_profile, input.topology);

    // Resolve ONLY the single pinned Exit TCP proxy (if any) rather than dumping daily proxies.
    let mut selected_tcp_proxy: Option<RenderedProxy> = None;
    let mut unresolved_pinned_game_target: Option<String> = None;
    if let Some(ref raw_target) = gb.pinned_tcp_target {
        let want = raw_target.trim();
        if !want.is_empty() && !is_reserved_proxy_name(want) {
            if let Some(found) = base_proxies.iter().find(|p| p.name == want) {
                selected_tcp_proxy = Some(found.clone());
            } else if let Some(topo) = input.topology
                && let Some(ex) = topo
                    .visible_exits
                    .iter()
                    .find(|e| e.node_id == want || e.name == want)
                && let Some(found) = base_proxies
                    .iter()
                    .find(|p| p.name == ex.name || p.name.contains(&ex.node_id))
            {
                selected_tcp_proxy = Some(found.clone());
            } else if gb.strict_pinned_target {
                unresolved_pinned_game_target = Some(want.to_string());
            }
        }
    }

    let proxies: Vec<RenderedProxy> = selected_tcp_proxy.into_iter().collect();
    let proxy_names_vec: Vec<String> = proxies.iter().map(|p| p.name.clone()).collect();
    let hidden_adapter = gb
        .loopback_adapter
        .as_ref()
        .filter(|a| a.socks5_port > 0 && gb.has_selectors());
    let hidden_game_accel_emitted = hidden_adapter.is_some();

    let mut effective_rules: Vec<String> = Vec::new();
    let mut seen_rules: HashSet<String> = HashSet::new();
    let mut push_rule = |rule: String| {
        if seen_rules.insert(rule.clone()) {
            effective_rules.push(rule);
        }
    };

    // 1. Non-overridable daemon, loopback, LAN, overlay, control-plane, and carrier safeguards.
    push_rule("DOMAIN-SUFFIX,itachi.fans,DIRECT".to_string());
    push_rule("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".to_string());
    push_rule("IP-CIDR6,::1/128,DIRECT,no-resolve".to_string());
    push_rule("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve".to_string());
    push_rule("IP-CIDR6,fd72:6f6f:6d6c::/48,DIRECT,no-resolve".to_string());
    push_rule("PROCESS-NAME,meshharbord.exe,DIRECT".to_string());
    push_rule("PROCESS-NAME,meshharbord,DIRECT".to_string());
    push_rule("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string());
    push_rule("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string());
    push_rule("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string());
    // Exclude RFC 2544 / ULA Fake-IP spaces (`198.18.0.0/15`, `fc00::/16`) so upstream LAN/router
    // transparent proxies (ShellCrash / Clash / Sing-box) keep resolving & proxying untouched!
    push_rule("IP-CIDR,198.18.0.0/15,DIRECT,no-resolve".to_string());
    push_rule("IP-CIDR6,fc00::/16,DIRECT,no-resolve".to_string());
    if let Some(topo) = input.topology {
        for host in &topo.control_plane_hosts {
            let h = host.trim();
            if h.is_empty() || h.eq_ignore_ascii_case("itachi.fans") || h.ends_with(".itachi.fans")
            {
                continue;
            }
            if let Ok(ip) = h.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => push_rule(format!("IP-CIDR,{v4}/32,DIRECT,no-resolve")),
                    IpAddr::V6(v6) => push_rule(format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve")),
                }
            } else {
                push_rule(format!("DOMAIN,{h},DIRECT"));
            }
        }
        for ip_s in &topo.transport_bypass_ips {
            if let Ok(ip) = ip_s.trim().parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => push_rule(format!("IP-CIDR,{v4}/32,DIRECT,no-resolve")),
                    IpAddr::V6(v6) => push_rule(format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve")),
                }
            }
        }
        for entry in &topo.granted_entries {
            for ep in &entry.endpoints {
                if let Ok(ip) = ep.host.trim().parse::<IpAddr>() {
                    match ip {
                        IpAddr::V4(v4) => push_rule(format!("IP-CIDR,{v4}/32,DIRECT,no-resolve")),
                        IpAddr::V6(v6) => push_rule(format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve")),
                    }
                }
            }
        }
        for exit in &topo.visible_exits {
            for ep in &exit.direct_endpoints {
                if let Ok(ip) = ep.host.trim().parse::<IpAddr>() {
                    match ip {
                        IpAddr::V4(v4) => push_rule(format!("IP-CIDR,{v4}/32,DIRECT,no-resolve")),
                        IpAddr::V6(v6) => push_rule(format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve")),
                    }
                }
            }
        }
    }
    for ip_s in input.extra_exclude_ips {
        let trimmed = ip_s.trim();
        if let Some((canon, is_v6)) = meshharbor_node_core::route_planner::canonicalize_cidr(trimmed)
        {
            if is_v6 {
                push_rule(format!("IP-CIDR6,{canon},DIRECT,no-resolve"));
            } else if canon != "100.64.0.0/10" {
                push_rule(format!("IP-CIDR,{canon},DIRECT,no-resolve"));
            }
        }
    }

    // 2. Typed Game Boost rules (ONLY when non-empty selectors exist — empty NEVER captures all UDP!)
    let resolved_tcp = proxy_names_vec.first().map(String::as_str);
    emit_typed_game_boost_rules(gb, resolved_tcp, hidden_game_accel_emitted, &mut push_rule);

    // 3. All non-game traffic goes DIRECT!
    push_rule("MATCH,DIRECT".to_string());

    let log_level = tuning
        .map(|t| t.log_level.as_str())
        .filter(|s| matches!(*s, "debug" | "info" | "warning" | "error" | "silent"))
        .unwrap_or(DEFAULT_LOG_LEVEL);
    let tun_stack_effective = tuning
        .map(|t| t.tun_stack.as_str())
        .filter(|s| matches!(*s, "system" | "gvisor" | "mixed"))
        .unwrap_or("mixed");
    let tun_strict_route = tuning
        .map(|t| t.tun_strict_route)
        .unwrap_or(DEFAULT_TUN_STRICT_ROUTE);
    let is_router_profile = cfg!(feature = "router") || super::openwrt_mix::is_openwrt_host();
    let geodata_loader = geodata_loader_for_profile(is_router_profile);

    let mut skip_cidrs: Vec<String> = Vec::new();
    for raw in &gb.cidrs {
        if let Some((canon, _)) = meshharbor_node_core::route_planner::canonicalize_cidr(raw)
            && !skip_cidrs.iter().any(|c| c.eq_ignore_ascii_case(&canon))
        {
            skip_cidrs.push(canon);
        }
    }
    for raw in DEFAULT_GAME_BOOST_SNIFFER_SKIP_CIDRS {
        if !skip_cidrs.iter().any(|c| c.eq_ignore_ascii_case(raw)) {
            skip_cidrs.push((*raw).to_string());
        }
    }

    for raw in ["198.18.0.0/15", "fc00::/16"] {
        if !skip_cidrs.iter().any(|c| c.eq_ignore_ascii_case(raw)) {
            skip_cidrs.push(raw.to_string());
        }
    }

    let mut excludes = build_tun_exclude_cidrs(
        input.topology,
        input.subscription_profile,
        &[],
        input.extra_exclude_ips,
        false,
    );
    // Never capture upstream router/Clash Fake-IP ranges (`198.18.0.0/15` + `fc00::/16`) in GameOnly!
    for cidr in ["198.18.0.0/15", "fc00::/16"] {
        if !excludes.iter().any(|c| c.eq_ignore_ascii_case(cidr)) {
            excludes.push(cidr.to_string());
        }
    }
    excludes.sort();
    let _ = tun_strict_route;

    let mut yaml = String::with_capacity(4096);
    yaml.push_str("# Auto-generated by MeshHarbor daemon (GameOnly standalone TUN capture)\n");
    yaml.push_str("mixed-port: 0\n");
    yaml.push_str("allow-lan: false\n");
    yaml.push_str("bind-address: \"127.0.0.1\"\n");
    yaml.push_str("mode: rule\n");
    // Separate DNS AAAA resolution from TUN IPv6 routing (`R7 P1-10`): Mihomo computes
    // effective DNS IPv6 as `dns.ipv6 && general.ipv6` (`hub/executor/executor.go:249`).
    // Under `prefer_ipv4`/`allow_direct`, keep `ipv6: true` + `dns.ipv6: true` so intercepted
    // AAAA-only lookups keep working while clearing `tun.inet6-address: []` so non-game IPv6
    // traffic bypasses TUN directly over the native OS stack!
    yaml.push_str(&format!("ipv6: {dns_ipv6}\n"));
    yaml.push_str(&format!("keep-alive-idle: {DEFAULT_KEEP_ALIVE_IDLE_SECS}\n"));
    yaml.push_str(&format!(
        "keep-alive-interval: {DEFAULT_KEEP_ALIVE_INTERVAL_SECS}\n"
    ));
    yaml.push_str(&format!("log-level: {log_level}\n"));
    yaml.push_str("geodata-mode: true\n");
    yaml.push_str(&format!("geodata-loader: {geodata_loader}\n"));
    yaml.push_str(&format!(
        "external-controller: {}\n",
        yaml_str(&format!("127.0.0.1:{}", input.ctrl_port))
    ));
    yaml.push_str(&format!("secret: {}\n", yaml_str(input.ctrl_secret)));
    yaml.push_str("profile:\n  store-selected: false\n  store-fake-ip: false\n");
    // In-process NTP clock-offset sync (`write-to-system: false`) keeps SS2022 timestamps valid
    // even when the host OS clock drifts, without modifying the OS clock (`P1-1`).
    yaml.push_str("ntp:\n");
    yaml.push_str("  enable: true\n");
    yaml.push_str("  write-to-system: false\n");
    yaml.push_str("  server: \"ntp.aliyun.com\"\n");
    yaml.push_str("  port: 123\n");
    yaml.push_str("  interval: 30\n");

    yaml.push_str("tun:\n");
    yaml.push_str("  enable: true\n");
    yaml.push_str(&format!("  stack: {tun_stack_effective}\n"));
    // GameOnly MUST NOT enforce strict-route; all non-game apps keep their upstream
    // LAN/router routing (including ShellCrash Fake-IP `198.18.0.0/15`) intact.
    yaml.push_str("  strict-route: false\n");
    yaml.push_str(&format!("  mtu: {GAME_BOOST_TUN_MTU}\n"));
    yaml.push_str(&format!("  udp-timeout: {DEFAULT_TUN_UDP_TIMEOUT_SECS}\n"));
    yaml.push_str("  auto-route: true\n");
    yaml.push_str("  auto-detect-interface: true\n");
    if dns_ipv6 && !tun_ipv6 {
        // Explicit empty `inet6-address` overrides Mihomo's default `fdfe:dcba:9876::1/126`
        // so `prefer_ipv4`/`allow_direct` installs ZERO IPv6 TUN routes while keeping DNS AAAA
        // lookups enabled (`R7 P1-10`).
        yaml.push_str("  inet6-address: []\n");
    }
    yaml.push_str("  dns-hijack:\n");
    yaml.push_str("    - \"any:53\"\n");
    yaml.push_str("    - \"tcp://any:53\"\n");
    yaml.push_str("  route-exclude-address:\n");
    for cidr in excludes {
        yaml.push_str(&format!("    - {}\n", yaml_str(&cidr)));
    }

    // Build exact available vs known-absent outbound sets so inherited Daily DNS upstreams
    // referencing absent proxy groups (e.g. `#WorkProxy` or `#🚀 节点选择`) are dropped while
    // genuine local OS interface bindings (e.g. `#Ethernet`) and built-ins (`#DIRECT`) are
    // preserved (`R7 P1-11`).
    let mut available_dns_targets: HashSet<&str> = [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "COMPATIBLE",
        "RULES",
    ]
    .into_iter()
    .collect();
    for p in &proxies {
        available_dns_targets.insert(p.name.as_str());
    }
    let mut known_absent_daily_targets: HashSet<String> = HashSet::new();
    for built_in_group in [
        GROUP_NODE_SELECT,
        GROUP_AUTO_SELECT,
        GROUP_FAILOVER,
        GROUP_LOAD_BALANCE,
        GROUP_DOMESTIC,
        GROUP_ADBLOCK,
        GROUP_FINAL,
        GROUP_SHARED_AUTH,
        GROUP_GLOBAL_DIRECT,
    ] {
        known_absent_daily_targets.insert(built_in_group.to_string());
    }
    for &(bg, _) in CANONICAL_BUSINESS_GROUPS {
        known_absent_daily_targets.insert(bg.to_string());
    }
    for &rg in CANONICAL_REGION_ORDER {
        known_absent_daily_targets.insert(rg.to_string());
    }
    for p in &base_proxies {
        if !available_dns_targets.contains(p.name.as_str()) {
            known_absent_daily_targets.insert(p.name.clone());
        }
    }
    if let Some(sub) = input.subscription_profile {
        for g in &sub.confirmed_ip_groups {
            if !g.group_name.trim().is_empty() {
                known_absent_daily_targets.insert(g.group_name.trim().to_string());
            }
        }
    }
    if let Some(ov) = global_override {
        for p in ov.prepend_proxies.iter().chain(ov.append_proxies.iter()) {
            if !available_dns_targets.contains(p.name.as_str()) {
                known_absent_daily_targets.insert(p.name.clone());
            }
        }
        for g in ov
            .prepend_proxy_groups
            .iter()
            .chain(ov.append_proxy_groups.iter())
        {
            known_absent_daily_targets.insert(g.name.clone());
        }
    }

    // Preserve user `hosts:` and `dns.nameserver-policy` / `dns.use-hosts` from `global_override`
    // so corporate split-DNS zones and private LAN hostnames remain reachable in `GameOnly`
    // (`P1-07`), filtering out upstreams bound to absent Daily proxy groups and `rule-set:` keys
    // that depend on omitted Daily `rule-providers` (`R7 P1-11`).
    let mut game_only_ns_policy: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut game_only_use_hosts: Option<bool> = None;
    if let Some(ov) = global_override {
        if !ov.hosts.is_empty() {
            yaml.push_str("hosts:\n");
            for (domain, ips) in &ov.hosts {
                if ips.len() == 1 {
                    yaml.push_str(&format!(
                        "  {}: {}\n",
                        yaml_str(domain),
                        yaml_str(&ips[0])
                    ));
                } else {
                    yaml.push_str(&format!("  {}:\n", yaml_str(domain)));
                    for ip in ips {
                        yaml.push_str(&format!("    - {}\n", yaml_str(ip)));
                    }
                }
            }
        }
        game_only_use_hosts = ov
            .dns
            .use_hosts
            .or_else(|| (!ov.hosts.is_empty()).then_some(true));
        for (pat, servers) in &ov.dns.nameserver_policy {
            let Some(clean_pat) = sanitize_game_only_ns_policy_key(pat) else {
                continue;
            };
            let filtered = sanitize_game_only_dns_upstreams(
                servers,
                &available_dns_targets,
                &known_absent_daily_targets,
                iface_exists,
            );
            if !filtered.is_empty() {
                game_only_ns_policy.insert(clean_pat, filtered);
            }
        }
    }

    // Collect active game domains + game CDN domains + non-IP game proxy/relay/control-plane
    // hostnames that MUST resolve to real public IPs via encrypted IP-DoH so an upstream
    // transparent UDP/53 Fake-IP proxy (e.g. home-router ShellCrash) can never hijack game
    // traffic or relay endpoints into `198.18.0.0/15`, while all non-game domains preserve the
    // host's configured OS / private / split-DNS resolvers (`nameserver: ["system"]` or custom
    // `tuning.dns_nameservers`, `P1-07`)!
    let doh_servers = vec![
        "https://223.5.5.5/dns-query".to_string(),
        "https://1.12.12.12/dns-query".to_string(),
    ];
    let mut push_doh_domain = |raw: &str, suffix_wildcard: bool| {
        let norm = raw
            .trim()
            .trim_start_matches("+.")
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if norm.is_empty()
            || norm.parse::<IpAddr>().is_ok()
            || norm
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || matches!(c, ',' | '/' | '\\'))
        {
            return;
        }
        let pat = if suffix_wildcard {
            format!("+.{norm}")
        } else {
            norm
        };
        game_only_ns_policy.insert(pat, doh_servers.clone());
    };
    for dom in &gb.game_domains {
        push_doh_domain(dom, true);
    }
    if gb.has_selectors() {
        let cdn_domains: Vec<&str> = if gb.bulk_cdn_domains.is_empty() {
            super::game_boost::COEXIST_BULK_CDN_BYPASS_DOMAINS.to_vec()
        } else {
            gb.bulk_cdn_domains.iter().map(String::as_str).collect()
        };
        for dom in cdn_domains {
            push_doh_domain(dom, true);
        }
    }
    for p in &proxies {
        if let RenderedProxyTransport::Native { server, .. } = &p.transport {
            push_doh_domain(server, false);
        }
    }
    push_doh_domain("ntp.aliyun.com", false);
    if let Some(topo) = input.topology {
        for host in &topo.control_plane_hosts {
            push_doh_domain(host, false);
        }
        for entry in &topo.granted_entries {
            for ep in &entry.endpoints {
                push_doh_domain(&ep.host, false);
            }
        }
        for exit in &topo.visible_exits {
            for ep in &exit.direct_endpoints {
                push_doh_domain(&ep.host, false);
            }
        }
    }

    // Enable `redir-host` DNS in GameOnly so:
    // 1. Wintun's `192.0.2.2:53` DNS server ALWAYS answers cleanly (zero SERVFAIL even on older
    //    Mihomo cores without `EXP_DisableDNSHijack`).
    // 2. Non-game domains use `nameserver: ["system"]` (or user-configured `tuning.dns_nameservers`)
    //    bound to the physical uplink via `auto-detect-interface: true` (skipping blacklisted Wintun
    //    `192.0.2.2`), preserving private LAN zones, corporate split DNS, ISP DHCP DNS, AND
    //    home-router ShellCrash transparent UDP/53 Fake-IP resolution (`198.18.x.x`) seamlessly (`P1-07`)!
    // 3. Game domains + game TCP proxy / relay hostnames resolve over literal-IP HTTPS DoH
    //    (`https://223.5.5.5/dns-query`, `https://1.12.12.12/dns-query`) — zero DNS bootstrap cycle,
    //    immune to router UDP/53 Fake-IP hijacking, and bound to physical NIC (zero TUN loop).
    // 4. `fake-ip-range: 192.0.2.1/30` keeps the Meta TUN adapter strictly off `198.18.0.0/15`.
    yaml.push_str("dns:\n");
    yaml.push_str("  enable: true\n");
    yaml.push_str(&format!("  ipv6: {dns_ipv6}\n"));
    yaml.push_str("  enhanced-mode: redir-host\n");
    yaml.push_str("  fake-ip-range: 192.0.2.1/30\n");
    if let Some(use_hosts) = game_only_use_hosts {
        yaml.push_str(&format!("  use-hosts: {use_hosts}\n"));
    }
    yaml.push_str("  default-nameserver:\n");
    yaml.push_str("    - 223.5.5.5\n");
    yaml.push_str("    - 119.29.29.29\n");
    yaml.push_str("  proxy-server-nameserver:\n");
    yaml.push_str("    - \"https://223.5.5.5/dns-query\"\n");
    yaml.push_str("    - \"https://1.12.12.12/dns-query\"\n");
    yaml.push_str("  nameserver:\n");
    let effective_nameservers = tuning
        .and_then(|t| t.dns_nameservers.as_deref())
        .map(|list| {
            sanitize_game_only_dns_upstreams(
                list,
                &available_dns_targets,
                &known_absent_daily_targets,
                iface_exists,
            )
        })
        .filter(|list| !list.is_empty());
    if let Some(custom_ns) = effective_nameservers {
        for ns in custom_ns {
            yaml.push_str(&format!("    - {}\n", yaml_str(&ns)));
        }
    } else {
        yaml.push_str("    - \"system\"\n");
    }
    if !game_only_ns_policy.is_empty() {
        yaml.push_str("  nameserver-policy:\n");
        for (key, servers) in &game_only_ns_policy {
            if servers.len() == 1 {
                yaml.push_str(&format!(
                    "    {}: {}\n",
                    yaml_str(key),
                    yaml_str(&servers[0])
                ));
            } else {
                yaml.push_str(&format!("    {}:\n", yaml_str(key)));
                for srv in servers {
                    yaml.push_str(&format!("      - {}\n", yaml_str(srv)));
                }
            }
        }
    }

    yaml.push_str("sniffer:\n");
    yaml.push_str("  enable: true\n");
    yaml.push_str("  override-destination: false\n");
    yaml.push_str("  sniff:\n");
    yaml.push_str("    HTTP:\n");
    yaml.push_str("      ports: [80, 8080-8880]\n");
    yaml.push_str("    TLS:\n");
    yaml.push_str("      ports: [443, 8443]\n");
    yaml.push_str("    QUIC:\n");
    yaml.push_str("      ports: [443, 8443]\n");
    yaml.push_str("  skip-dst-address:\n");
    for cidr in &skip_cidrs {
        yaml.push_str(&format!("    - {}\n", yaml_str(cidr)));
    }

    if proxies.is_empty() && hidden_adapter.is_none() {
        yaml.push_str("proxies: []\n");
    } else {
        yaml.push_str("proxies:\n");
        for p in &proxies {
            emit_rendered_proxy_yaml(&mut yaml, p, input.bridge_port, input.bridge_secret);
        }
        if let Some(adapter) = hidden_adapter {
            emit_hidden_game_accel_proxy_yaml(&mut yaml, adapter);
        }
    }

    yaml.push_str("proxy-groups: []\n");
    yaml.push_str("rules:\n");
    for r in &effective_rules {
        yaml.push_str(&format!("  - {}\n", yaml_str(r)));
    }

    let rendered_outbounds: Vec<RenderedOutboundSummary> = proxies
        .iter()
        .map(|p| RenderedOutboundSummary {
            name: p.name.clone(),
            protocol: protocol_display_name(&p.transport),
        })
        .collect();

    MihomoRenderedConfig {
        yaml,
        tls_fallback_enabled: false,
        effective_rules,
        proxy_names: proxy_names_vec,
        group_names: Vec::new(),
        rendered_groups: Vec::new(),
        rendered_outbounds,
        uses_legacy_bridge: uses_legacy_bridge && !proxies.is_empty(),
        game_only_mode: true,
        hidden_game_accel_emitted,
        rendered_game_accel_adapter: hidden_adapter.map(|a| (a.socks5_port, a.adapter_gen)),
        unresolved_pinned_game_target,
        tun_enabled: true,
        tun_extra_exclude_ips: input.extra_exclude_ips.to_vec(),
        auto_protocol_candidates: Vec::new(),
    }
}

pub fn render_mihomo_config_with_game_boost(
    input: &MihomoConfigInput<'_>,
    tuning: Option<&AdvancedVpnSettings>,
    global_override: Option<&ParsedProfileOverride>,
    profile_override: Option<&ParsedProfileOverride>,
    game_boost: Option<&GameBoostMihomoTuning>,
) -> MihomoRenderedConfig {
    if let Some(gb) = game_boost
        && gb.enabled
        && gb.game_only_mode
    {
        return render_game_only_mihomo_config(input, tuning, global_override, gb);
    }

    let preset_trim = input.template_preset.trim();
    let is_single_mode = preset_trim.eq_ignore_ascii_case(NONE_TEMPLATE_ID)
        || preset_trim.eq_ignore_ascii_case("minimal")
        || preset_trim.eq_ignore_ascii_case("single");
    let requested_mode = normalize_mihomo_mode(input.route_mode);
    let ipv6 = ipv6_enabled(input.ipv6_policy);
    let mixed_port = if input.gateway_mode.eq_ignore_ascii_case("off") {
        0
    } else {
        input.listen_port
    };

    let (base_proxies, uses_legacy_bridge) =
        build_proxies(input.subscription_profile, input.topology);
    let extra_proxy_cap = global_override
        .map(|o| o.prepend_proxies.len() + o.append_proxies.len())
        .unwrap_or(0)
        + profile_override
            .map(|o| o.prepend_proxies.len() + o.append_proxies.len())
            .unwrap_or(0);
    let mut proxies: Vec<RenderedProxy> = Vec::with_capacity(base_proxies.len() + extra_proxy_cap);
    let mut used_proxy_names: HashSet<String> = HashSet::new();
    // Reserve `__mh_game_accel__` up front so no subscription or override proxy can ever hijack it.
    used_proxy_names.insert(HIDDEN_GAME_ACCEL_OUTBOUND.to_string());
    // Deterministic composition order: global override applied before per-profile override,
    // so per-profile prepends sit ahead of global prepends and per-profile appends follow global.
    if let Some(ov) = profile_override {
        for node in &ov.prepend_proxies {
            if let Some(rp) = build_native_proxy(node, &mut used_proxy_names) {
                proxies.push(rp);
            }
        }
    }
    if let Some(ov) = global_override {
        for node in &ov.prepend_proxies {
            if let Some(rp) = build_native_proxy(node, &mut used_proxy_names) {
                proxies.push(rp);
            }
        }
    }
    for mut p in base_proxies {
        if used_proxy_names.insert(p.name.clone()) {
            if let Some(ref mut cand) = p.auto_candidate {
                cand.name = p.name.clone();
            }
            proxies.push(p);
        } else {
            let mut idx = 2usize;
            loop {
                let candidate = format!("{} #{idx}", p.name);
                if used_proxy_names.insert(candidate.clone()) {
                    p.name = candidate;
                    if let Some(ref mut cand) = p.auto_candidate {
                        cand.name = p.name.clone();
                    }
                    proxies.push(p);
                    break;
                }
                idx += 1;
            }
        }
    }
    if let Some(ov) = global_override {
        for node in &ov.append_proxies {
            if let Some(rp) = build_native_proxy(node, &mut used_proxy_names) {
                proxies.push(rp);
            }
        }
    }
    if let Some(ov) = profile_override {
        for node in &ov.append_proxies {
            if let Some(rp) = build_native_proxy(node, &mut used_proxy_names) {
                proxies.push(rp);
            }
        }
    }

    let proxy_names_vec: Vec<String> = proxies.iter().map(|p| p.name.clone()).collect();
    let proxy_names_set: HashSet<String> = proxy_names_vec.iter().cloned().collect();
    let exits_or_direct: Vec<String> = if proxy_names_vec.is_empty() {
        vec!["DIRECT".to_string()]
    } else {
        proxy_names_vec.clone()
    };

    // Confirmed exit-IP groups supplied by the server-assigned subscription (`📍 City [IP]`).
    let confirmed_ip_groups: Vec<RenderedGroup> = input
        .subscription_profile
        .filter(|s| s.allowed)
        .map(|sub| {
            let mut seen_g = HashSet::new();
            let mut list: Vec<RenderedGroup> = sub
                .confirmed_ip_groups
                .iter()
                .filter_map(|g| {
                    let gname = g.group_name.trim();
                    if gname.is_empty()
                        || proxy_names_set.contains(gname)
                        || !seen_g.insert(gname.to_string())
                    {
                        return None;
                    }
                    let members: Vec<String> = g
                        .node_names
                        .iter()
                        .filter(|m| proxy_names_set.contains(m.as_str()))
                        .cloned()
                        .collect();
                    (!members.is_empty()).then(|| RenderedGroup {
                        name: gname.to_string(),
                        kind: "url-test",
                        proxies: members,
                        default_selected: None,
                        url: Some(DEFAULT_TEST_URL.to_string()),
                        interval: Some(300),
                        tolerance: Some(50),
                        strategy: None,
                        lazy: true,
                    })
                })
                .collect();
            list.sort_by(|a, b| compare_node_names(&a.name, &b.name));
            list
        })
        .unwrap_or_default();

    // Build proxy-groups cleanly for Single (`none`/`minimal`/`single`) vs Smart Groups (`xboard`/custom).
    let mut groups: Vec<RenderedGroup> = Vec::new();
    let mut available_providers: HashSet<String> = HashSet::new();
    let tls_fallback_val: Option<serde_json::Value>;
    let effective_rule_providers: Option<serde_json::Value>;

    if is_single_mode {
        tls_fallback_val = None;
        effective_rule_providers = None;

        // `🚀 节点选择`: sorted via exact `$choiceRank` (`[exits A-Z..., 📍 City [IP]..., ♻️ 自动选择, DIRECT]`)
        let mut node_select_members = Vec::new();
        for p in &proxy_names_vec {
            push_unique(&mut node_select_members, p.clone());
        }
        let mut confirmed_set: HashSet<String> = HashSet::new();
        for cg in &confirmed_ip_groups {
            confirmed_set.insert(cg.name.clone());
            push_unique(&mut node_select_members, cg.name.clone());
        }
        push_unique(&mut node_select_members, GROUP_AUTO_SELECT);
        push_unique(&mut node_select_members, "DIRECT");
        let empty_set: HashSet<String> = HashSet::new();
        sort_select_candidates(
            &mut node_select_members,
            &proxy_names_set,
            &confirmed_set,
            &empty_set,
        );

        groups.push(RenderedGroup {
            name: GROUP_NODE_SELECT.to_string(),
            kind: "select",
            default_selected: node_select_members
                .iter()
                .find(|m| m.as_str() == GROUP_AUTO_SELECT)
                .cloned(),
            proxies: node_select_members,
            url: None,
            interval: None,
            tolerance: None,
            strategy: None,
            lazy: false,
        });
        groups.push(RenderedGroup {
            name: GROUP_AUTO_SELECT.to_string(),
            kind: "url-test",
            proxies: exits_or_direct.clone(),
            default_selected: None,
            url: Some(DEFAULT_TEST_URL.to_string()),
            interval: Some(300),
            tolerance: Some(50),
            strategy: None,
            lazy: true,
        });
        groups.extend(confirmed_ip_groups);
    } else {
        tls_fallback_val = Some(sanitize_tls_fallback(
            input.template.and_then(|t| t.tls_fallback.as_ref()),
        ));
        let rp_val = input
            .template
            .and_then(|t| t.rule_providers.as_ref())
            .filter(|v| v.as_object().is_some_and(|m| !m.is_empty()))
            .cloned()
            .unwrap_or_else(default_xboard_rule_providers);
        if let Some(rp_obj) = rp_val.as_object() {
            for k in rp_obj.keys() {
                available_providers.insert(k.clone());
            }
        }
        effective_rule_providers = Some(rp_val);

        // 1. Populated Country/Region url-test groups (exact XBoard 31-region canonical order,
        //    resolving BOTH legacy & unified exit names including `RuVDS(FRA)` -> `🇩🇪 德国`,
        //    and strictly omitting empty regions!).
        let mut by_region: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut by_city: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let use_confirmed_ip_groups = !confirmed_ip_groups.is_empty();
        for p in &proxies {
            let rname =
                resolve_exit_region_group(&p.name, &p.region_code, p.region_label.as_deref());
            by_region.entry(rname).or_default().push(p.name.clone());

            if !use_confirmed_ip_groups {
                let city_opt = p
                    .city
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| infer_exit_city_name(&p.name));
                if let Some(city) = city_opt {
                    let city_group_name = format!("📍 {city}");
                    if !proxy_names_set.contains(&city_group_name) {
                        by_city
                            .entry(city_group_name)
                            .or_default()
                            .push(p.name.clone());
                    }
                }
            }
        }
        for members in by_region.values_mut() {
            members.sort_by(|a, b| compare_node_names(a, b));
        }
        for members in by_city.values_mut() {
            members.sort_by(|a, b| compare_node_names(a, b));
        }

        let mut region_groups: Vec<RenderedGroup> = Vec::new();
        let mut seen_region_names: HashSet<String> = HashSet::new();
        for &canonical_name in CANONICAL_REGION_ORDER {
            if let Some(members) = by_region.get(canonical_name)
                && !members.is_empty()
            {
                seen_region_names.insert(canonical_name.to_string());
                region_groups.push(RenderedGroup {
                    name: canonical_name.to_string(),
                    kind: "url-test",
                    proxies: members.clone(),
                    default_selected: None,
                    url: Some(DEFAULT_TEST_URL.to_string()),
                    interval: Some(300),
                    tolerance: Some(50),
                    strategy: None,
                    lazy: true,
                });
            }
        }
        for (rname, members) in &by_region {
            if !seen_region_names.contains(rname) && !members.is_empty() {
                region_groups.push(RenderedGroup {
                    name: rname.clone(),
                    kind: "url-test",
                    proxies: members.clone(),
                    default_selected: None,
                    url: Some(DEFAULT_TEST_URL.to_string()),
                    interval: Some(300),
                    tolerance: Some(50),
                    strategy: None,
                    lazy: true,
                });
            }
        }
        let region_group_names: Vec<String> =
            region_groups.iter().map(|g| g.name.clone()).collect();
        let country_set: HashSet<String> = region_group_names.iter().cloned().collect();

        // 2. Populated Verified Exit-IP groups (`📍 City [IP]`) OR inferred City/Exit url-test
        //    groups (`📍 Frankfurt`, `📍 HongKong`, ...), sorted A-Z and placed immediately
        //    AFTER country groups and BEFORE business groups!
        let (city_group_names, city_groups): (Vec<String>, Vec<RenderedGroup>) =
            if use_confirmed_ip_groups {
                let names: Vec<String> = confirmed_ip_groups
                    .iter()
                    .map(|g| g.name.clone())
                    .collect();
                (names, confirmed_ip_groups)
            } else {
                let mut names: Vec<String> = by_city.keys().cloned().collect();
                names.sort_by(|a, b| compare_node_names(a, b));
                let grps: Vec<RenderedGroup> = names
                    .iter()
                    .filter_map(|cname| {
                        let members = by_city.get(cname)?;
                        (!members.is_empty()).then(|| RenderedGroup {
                            name: cname.clone(),
                            kind: "url-test",
                            proxies: members.clone(),
                            default_selected: None,
                            url: Some(DEFAULT_TEST_URL.to_string()),
                            interval: Some(300),
                            tolerance: Some(50),
                            strategy: None,
                            lazy: true,
                        })
                    })
                    .collect();
                (names, grps)
            };
        let city_set: HashSet<String> = city_group_names.iter().cloned().collect();

        // Helper to assemble + `$choiceRank`-sort candidates for any non-fixed `select` group.
        let build_ranked_select_members =
            |extra_metas: &[&str], offer_direct: bool, offer_reject: bool| -> Vec<String> {
                let mut members = Vec::with_capacity(
                    proxy_names_vec.len()
                        + city_group_names.len()
                        + region_group_names.len()
                        + extra_metas.len()
                        + 2,
                );
                for p in &proxy_names_vec {
                    push_unique(&mut members, p.clone());
                }
                for cg in &city_group_names {
                    push_unique(&mut members, cg.clone());
                }
                for rg in &region_group_names {
                    push_unique(&mut members, rg.clone());
                }
                for &meta in extra_metas {
                    push_unique(&mut members, meta);
                }
                if offer_direct {
                    push_unique(&mut members, "DIRECT");
                }
                if offer_reject {
                    push_unique(&mut members, "REJECT");
                }
                sort_select_candidates(&mut members, &proxy_names_set, &city_set, &country_set);
                if members.is_empty() {
                    members.push("DIRECT".to_string());
                }
                members
            };

        // Section 1: Top selectors (`🚀 节点选择`, `♻️ 自动选择`, `🔄 故障转移`, `⚖️ 负载均衡`)
        let node_sel_proxies = build_ranked_select_members(
            &[GROUP_LOAD_BALANCE, GROUP_FAILOVER, GROUP_AUTO_SELECT],
            true,
            false,
        );
        groups.push(RenderedGroup {
            name: GROUP_NODE_SELECT.to_string(),
            kind: "select",
            default_selected: node_sel_proxies
                .iter()
                .find(|m| m.as_str() == GROUP_AUTO_SELECT)
                .cloned(),
            proxies: node_sel_proxies,
            url: None,
            interval: None,
            tolerance: None,
            strategy: None,
            lazy: false,
        });
        groups.push(RenderedGroup {
            name: GROUP_AUTO_SELECT.to_string(),
            kind: "url-test",
            proxies: exits_or_direct.clone(),
            default_selected: None,
            url: Some(DEFAULT_TEST_URL.to_string()),
            interval: Some(300),
            tolerance: Some(50),
            strategy: None,
            lazy: true,
        });
        groups.push(RenderedGroup {
            name: GROUP_FAILOVER.to_string(),
            kind: "fallback",
            proxies: exits_or_direct.clone(),
            default_selected: None,
            url: Some(DEFAULT_TEST_URL.to_string()),
            interval: Some(300),
            tolerance: None,
            strategy: None,
            lazy: true,
        });
        groups.push(RenderedGroup {
            name: GROUP_LOAD_BALANCE.to_string(),
            kind: "load-balance",
            proxies: exits_or_direct.clone(),
            default_selected: None,
            url: Some(DEFAULT_TEST_URL.to_string()),
            interval: Some(300),
            tolerance: None,
            strategy: Some("consistent-hashing".to_string()),
            lazy: true,
        });

        // Section 2: Populated Country/Region url-test groups (canonical XBoard order)
        groups.extend(region_groups);

        // Section 3: Populated City/Exit url-test groups (`📍 <City>`, sorted A-Z)
        groups.extend(city_groups);

        // Section 4: Business/Service `select` groups (exact XBoard order!)
        let mut emitted_names: HashSet<String> = groups.iter().map(|g| g.name.clone()).collect();
        let build_manual_only_members = |preferred: &[String],
                                         valid_targets: &HashSet<String>,
                                         self_name: &str,
                                         offer_direct: bool,
                                         offer_reject: bool|
         -> Vec<String> {
            let is_auto = |cand: &str| -> bool {
                matches!(
                    cand,
                    GROUP_NODE_SELECT
                        | GROUP_AUTO_SELECT
                        | GROUP_FAILOVER
                        | GROUP_LOAD_BALANCE
                ) || city_set.contains(cand)
                    || country_set.contains(cand)
                    || meshharbor_vpn_core::templates::is_regional_flag_group(cand)
            };
            let mut members = Vec::with_capacity(proxy_names_vec.len() + preferred.len() + 2);
            for cand in preferred {
                let nc = normalize_group_name(cand);
                if nc != self_name && valid_targets.contains(&nc) && !is_auto(&nc) {
                    push_unique(&mut members, nc);
                }
            }
            for p in &proxy_names_vec {
                push_unique(&mut members, p.clone());
            }
            if offer_direct || members.is_empty() {
                push_unique(&mut members, "DIRECT");
            }
            if offer_reject {
                push_unique(&mut members, "REJECT");
            }
            sort_select_candidates(&mut members, &proxy_names_set, &city_set, &country_set);
            members
        };
        if let Some(tpl) = input.template {
            let mut valid_targets: HashSet<String> = emitted_names.clone();
            valid_targets.extend(proxy_names_set.iter().cloned());
            valid_targets.insert("DIRECT".to_string());
            valid_targets.insert("REJECT".to_string());
            valid_targets.insert(GROUP_DOMESTIC.to_string());
            valid_targets.insert(GROUP_FINAL.to_string());
            valid_targets.insert(GROUP_ADBLOCK.to_string());

            let mut ordered_biz: Vec<(usize, String, bool, bool, bool, String, Vec<String>)> =
                Vec::new();
            for (orig_idx, g) in tpl.groups.iter().enumerate() {
                let norm = normalize_group_name(&g.name);
                if norm.is_empty()
                    || emitted_names.contains(&norm)
                    || fixed_bottom_group_order_index(&norm).is_some()
                    || norm == GROUP_GLOBAL_DIRECT
                {
                    continue;
                }
                valid_targets.insert(norm.clone());
                let rank = business_group_order_index(&norm)
                    .unwrap_or(CANONICAL_BUSINESS_GROUPS.len() + orig_idx);
                ordered_biz.push((
                    rank,
                    norm,
                    g.offer_direct,
                    g.offer_reject,
                    g.manual_only,
                    g.default_target.clone(),
                    g.preferred_candidates.clone(),
                ));
            }
            ordered_biz.sort_by_key(|(rank, _, _, _, _, _, _)| *rank);
            for (_, name, offer_direct, offer_reject, manual_only, default_target, preferred) in
                ordered_biz
            {
                if !emitted_names.insert(name.clone()) {
                    continue;
                }
                let proxies = if manual_only {
                    build_manual_only_members(
                        &preferred,
                        &valid_targets,
                        &name,
                        offer_direct,
                        offer_reject,
                    )
                } else {
                    let mut members = build_ranked_select_members(
                        &[GROUP_NODE_SELECT, GROUP_AUTO_SELECT],
                        offer_direct,
                        offer_reject,
                    );
                    let mut added_extra = false;
                    for cand in &preferred {
                        let nc = normalize_group_name(cand);
                        if nc != name
                            && valid_targets.contains(&nc)
                            && !members.iter().any(|m| m == &nc)
                        {
                            members.push(nc);
                            added_extra = true;
                        }
                    }
                    if added_extra {
                        sort_select_candidates(
                            &mut members,
                            &proxy_names_set,
                            &city_set,
                            &country_set,
                        );
                    }
                    members
                };
                let default_selected = if name == GROUP_SHARED_AUTH {
                    None
                } else {
                    let norm_default = normalize_group_name(&default_target);
                    if !norm_default.is_empty() && proxies.iter().any(|m| m == &norm_default) {
                        Some(norm_default)
                    } else if proxies.iter().any(|m| m == GROUP_NODE_SELECT) {
                        Some(GROUP_NODE_SELECT.to_string())
                    } else {
                        None
                    }
                };
                groups.push(RenderedGroup {
                    name,
                    kind: "select",
                    proxies,
                    default_selected,
                    url: None,
                    interval: None,
                    tolerance: None,
                    strategy: None,
                    lazy: false,
                });
            }
        } else {
            // Built-in full XBoard 39 business groups when server template hasn't synced yet.
            let empty_targets: HashSet<String> = HashSet::new();
            for &(name, offer_direct) in CANONICAL_BUSINESS_GROUPS {
                if !emitted_names.insert(name.to_string()) {
                    continue;
                }
                let proxies = if name == GROUP_SHARED_AUTH {
                    build_manual_only_members(&[], &empty_targets, name, offer_direct, false)
                } else {
                    build_ranked_select_members(
                        &[GROUP_NODE_SELECT, GROUP_AUTO_SELECT],
                        offer_direct,
                        false,
                    )
                };
                let default_selected = if name == GROUP_SHARED_AUTH {
                    None
                } else {
                    proxies
                        .iter()
                        .find(|m| m.as_str() == GROUP_NODE_SELECT)
                        .cloned()
                };
                groups.push(RenderedGroup {
                    name: name.to_string(),
                    kind: "select",
                    proxies,
                    default_selected,
                    url: None,
                    interval: None,
                    tolerance: None,
                    strategy: None,
                    lazy: false,
                });
            }
        }

        // Section 5: Fixed bottom groups in exact XBoard / router ShellCrash order:
        // `🧭 国内优先` -> `🐟 漏网之鱼` -> `🛡 广告拦截`
        let (domestic_members, domestic_default) = if input.cn_bypass {
            (vec!["DIRECT".to_string()], Some("DIRECT".to_string()))
        } else {
            (
                vec![GROUP_NODE_SELECT.to_string(), "DIRECT".to_string()],
                Some(GROUP_NODE_SELECT.to_string()),
            )
        };
        groups.push(RenderedGroup {
            name: GROUP_DOMESTIC.to_string(),
            kind: "select",
            proxies: domestic_members,
            default_selected: domestic_default,
            url: None,
            interval: None,
            tolerance: None,
            strategy: None,
            lazy: false,
        });

        // `🐟 漏网之鱼`: full `$choiceRank` candidates ending in `DIRECT` for `tls-fallback` (`direct-race-proxies`)!
        let final_proxies = build_ranked_select_members(
            &[GROUP_NODE_SELECT, GROUP_AUTO_SELECT],
            true,
            false,
        );
        groups.push(RenderedGroup {
            name: GROUP_FINAL.to_string(),
            kind: "select",
            default_selected: final_proxies
                .iter()
                .find(|m| m.as_str() == GROUP_NODE_SELECT)
                .cloned(),
            proxies: final_proxies,
            url: None,
            interval: None,
            tolerance: None,
            strategy: None,
            lazy: false,
        });

        let (adblock_members, adblock_default) = if input.adblock_enabled {
            (
                vec!["REJECT".to_string(), "DIRECT".to_string()],
                Some("REJECT".to_string()),
            )
        } else {
            (
                vec!["DIRECT".to_string(), "REJECT".to_string()],
                Some("DIRECT".to_string()),
            )
        };
        groups.push(RenderedGroup {
            name: GROUP_ADBLOCK.to_string(),
            kind: "select",
            proxies: adblock_members,
            default_selected: adblock_default,
            url: None,
            interval: None,
            tolerance: None,
            strategy: None,
            lazy: false,
        });
    }

    // Compose global (`__global__`) then per-profile declarative proxy-groups overrides
    // (prepend / append), deduplicating names, stripping any attempt to hijack/include
    // `__mh_game_accel__`, and enforcing acyclic/valid member references.
    for ov in [global_override, profile_override].into_iter().flatten() {
        if !ov.prepend_proxy_groups.is_empty() {
            let mut prepended: Vec<RenderedGroup> = ov
                .prepend_proxy_groups
                .iter()
                .filter(|g| !is_hidden_internal_outbound(&g.name))
                .map(|g| {
                    let mut rg = convert_override_group(g);
                    rg.proxies.retain(|m| !is_hidden_internal_outbound(m));
                    rg
                })
                .collect();
            let prep_names: HashSet<String> = prepended.iter().map(|g| g.name.clone()).collect();
            groups.retain(|g| !prep_names.contains(&g.name));
            prepended.extend(groups);
            groups = prepended;
        }
        for og in &ov.append_proxy_groups {
            if is_hidden_internal_outbound(&og.name) {
                continue;
            }
            let mut rg = convert_override_group(og);
            rg.proxies.retain(|m| !is_hidden_internal_outbound(m));
            if let Some(existing) = groups.iter_mut().find(|g| g.name == rg.name) {
                *existing = rg;
            } else {
                groups.push(rg);
            }
        }
    }

    enforce_acyclic_valid_groups(&mut groups, &proxy_names_set);

    // Re-validate each group's `default_selected` against final `g.proxies` after overrides & cycle breaking.
    for g in &mut groups {
        if g.kind != "select" {
            g.default_selected = None;
        } else if let Some(ref want) = g.default_selected
            && !g.proxies.iter().any(|m| m == want)
        {
            g.default_selected = None;
        }
    }

    let group_names_vec: Vec<String> = groups.iter().map(|g| g.name.clone()).collect();
    let mut valid_targets: HashSet<String> = HashSet::new();
    valid_targets.insert("DIRECT".to_string());
    valid_targets.insert("REJECT".to_string());
    for p in &proxy_names_vec {
        valid_targets.insert(p.clone());
    }
    for g in &group_names_vec {
        valid_targets.insert(g.clone());
    }

    // Build rules with safety bypasses FIRST, then custom rules, then template/built-in rules.
    let final_target = if is_single_mode {
        GROUP_NODE_SELECT
    } else {
        GROUP_FINAL
    };
    let mut effective_rules: Vec<String> = Vec::new();
    let mut seen_rules: HashSet<String> = HashSet::new();
    let mut push_rule = |rule: String| {
        if seen_rules.insert(rule.clone()) {
            effective_rules.push(rule);
        }
    };

    // Mandatory safety bypasses so MeshHarbor daemon, control plane, and mesh overlay NEVER loop!
    push_rule("DOMAIN-SUFFIX,itachi.fans,DIRECT".to_string());
    push_rule("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve".to_string());
    push_rule("IP-CIDR6,fd72:6f6f:6d6c::/48,DIRECT,no-resolve".to_string());
    push_rule("PROCESS-NAME,meshharbord.exe,DIRECT".to_string());
    push_rule("PROCESS-NAME,meshharbord,DIRECT".to_string());
    if let Some(topo) = input.topology {
        for host in &topo.control_plane_hosts {
            let h = host.trim();
            if h.is_empty() || h.eq_ignore_ascii_case("itachi.fans") || h.ends_with(".itachi.fans")
            {
                continue;
            }
            if let Ok(ip) = h.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => push_rule(format!("IP-CIDR,{v4}/32,DIRECT,no-resolve")),
                    IpAddr::V6(v6) => push_rule(format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve")),
                }
            } else {
                push_rule(format!("DOMAIN,{h},DIRECT"));
            }
        }
        for ip_s in &topo.transport_bypass_ips {
            if let Ok(ip) = ip_s.trim().parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => push_rule(format!("IP-CIDR,{v4}/32,DIRECT,no-resolve")),
                    IpAddr::V6(v6) => push_rule(format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve")),
                }
            }
        }
        for entry in &topo.granted_entries {
            for ep in &entry.endpoints {
                if let Ok(ip) = ep.host.trim().parse::<IpAddr>() {
                    match ip {
                        IpAddr::V4(v4) => push_rule(format!("IP-CIDR,{v4}/32,DIRECT,no-resolve")),
                        IpAddr::V6(v6) => push_rule(format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve")),
                    }
                }
            }
        }
        for exit in &topo.visible_exits {
            for ep in &exit.direct_endpoints {
                if let Ok(ip) = ep.host.trim().parse::<IpAddr>() {
                    match ip {
                        IpAddr::V4(v4) => push_rule(format!("IP-CIDR,{v4}/32,DIRECT,no-resolve")),
                        IpAddr::V6(v6) => push_rule(format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve")),
                    }
                }
            }
        }
    }
    if let Some(sub) = input.subscription_profile {
        for node in &sub.nodes {
            let h = node.server.trim();
            if h.is_empty() || h.eq_ignore_ascii_case("itachi.fans") || h.ends_with(".itachi.fans")
            {
                continue;
            }
            if let Ok(ip) = h.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => push_rule(format!("IP-CIDR,{v4}/32,DIRECT,no-resolve")),
                    IpAddr::V6(v6) => push_rule(format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve")),
                }
            } else {
                push_rule(format!("DOMAIN,{h},DIRECT"));
            }
        }
    }
    for ip_s in input.extra_exclude_ips {
        let trimmed = ip_s.trim();
        if let Some((canon, is_v6)) = meshharbor_node_core::route_planner::canonicalize_cidr(trimmed)
        {
            if is_v6 {
                push_rule(format!("IP-CIDR6,{canon},DIRECT,no-resolve"));
            } else if canon != "100.64.0.0/10" {
                push_rule(format!("IP-CIDR,{canon},DIRECT,no-resolve"));
            }
        }
    }
    for ov in [global_override, profile_override].into_iter().flatten() {
        for node in ov.prepend_proxies.iter().chain(ov.append_proxies.iter()) {
            let h = node.server.trim();
            if h.is_empty() || h.eq_ignore_ascii_case("itachi.fans") || h.ends_with(".itachi.fans")
            {
                continue;
            }
            if let Ok(ip) = h.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => push_rule(format!("IP-CIDR,{v4}/32,DIRECT,no-resolve")),
                    IpAddr::V6(v6) => push_rule(format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve")),
                }
            } else {
                push_rule(format!("DOMAIN,{h},DIRECT"));
            }
        }
    }

    // Resolve live Game Boost tuning & hidden loopback adapter BEFORE assembling rules so:
    // 1. Compiler-emitted Game Boost rules ALWAYS sit immediately after mandatory safeguards
    //    (ahead of profile/global prepend-rules and App Rules regardless of save order!).
    // 2. When boosting alongside Daily `direct` or `global` route_mode, Mihomo stays in `mode: rule`
    //    and daily `direct`/`global` behavior is compiled AFTER the game block!
    let inferred_game_boost = if game_boost.is_none() {
        infer_game_boost_tuning_from_override(global_override)
    } else {
        None
    };
    let effective_game_boost = game_boost.or(inferred_game_boost.as_ref());
    let game_boost_enabled =
        effective_game_boost.is_some_and(|gb| gb.enabled || !gb.cidrs.is_empty());
    let live_gb_with_selectors = game_boost.filter(|gb| gb.enabled && gb.has_selectors());
    let hidden_game_adapter = live_gb_with_selectors
        .and_then(|gb| gb.loopback_adapter.as_ref())
        .filter(|a| a.socks5_port > 0);
    let hidden_game_accel_emitted = hidden_game_adapter.is_some();

    let mut unresolved_pinned_game_target: Option<String> = None;
    let resolved_game_tcp_target: Option<String> = if let Some(gb) = live_gb_with_selectors {
        match gb.pinned_tcp_target.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw_target) => {
                let norm = normalize_group_name(raw_target);
                if valid_targets.contains(&norm) {
                    Some(norm)
                } else if valid_targets.contains(raw_target) {
                    Some(raw_target.to_string())
                } else if let Some(topo) = input.topology
                    && let Some(ex) = topo
                        .visible_exits
                        .iter()
                        .find(|e| e.node_id == raw_target || e.name == raw_target)
                    && let Some(found) = proxies
                        .iter()
                        .find(|p| p.name == ex.name || p.name.contains(&ex.node_id))
                {
                    Some(found.name.clone())
                } else if gb.strict_pinned_target {
                    unresolved_pinned_game_target = Some(raw_target.to_string());
                    None
                } else {
                    Some(resolve_rule_target(&norm, &valid_targets, GROUP_NODE_SELECT).to_string())
                }
            }
            None => Some(GROUP_NODE_SELECT.to_string()),
        }
    } else {
        None
    };

    // Emit compiler-managed Game Boost block BEFORE profile/global prepend-rules and App Rules!
    let is_router_mix = input.gateway_mode.eq_ignore_ascii_case("router_mix");
    let surgical_game_tun_with_proxy = !input.gateway_mode.eq_ignore_ascii_case("tun")
        && !input.gateway_mode.eq_ignore_ascii_case("off")
        && !is_router_mix
        && live_gb_with_selectors.is_some();

    if surgical_game_tun_with_proxy {
        push_rule("IP-CIDR,198.18.0.0/15,DIRECT,no-resolve".to_string());
        push_rule("IP-CIDR6,fc00::/16,DIRECT,no-resolve".to_string());
    }

    if let Some(gb) = live_gb_with_selectors {
        emit_typed_game_boost_rules(
            gb,
            resolved_game_tcp_target.as_deref(),
            hidden_game_accel_emitted,
            &mut push_rule,
        );
    }

    if surgical_game_tun_with_proxy {
        // Daily VPN is in System/Local Proxy mode (NOT full-machine TUN): isolate ALL
        // non-game OS traffic entering the surgical Game-Capture TUN straight to DIRECT,
        // so daily VPN rules apply strictly to proxy-port (HTTP/SOCKS) traffic while
        // unrelated OS apps and upstream router transparent proxies remain 100% untouched.
        push_rule("IN-TYPE,TUN,DIRECT".to_string());
    }

    // Effective Mihomo mode: force `mode: rule` while live Game Boost rules are active so Daily
    // `direct` or `global` mode never bypasses the Game Boost block!
    let compile_daily_direct_or_global_as_rules =
        live_gb_with_selectors.is_some() && requested_mode != "rule";
    let mode = if compile_daily_direct_or_global_as_rules {
        "rule"
    } else {
        requested_mode
    };

    // Override prepend-rules (immediately after mandatory safety bypasses & live Game Boost block):
    // per-profile prepend-rules precede global prepend-rules so per-profile wins first-match.
    if compile_daily_direct_or_global_as_rules {
        if requested_mode == "direct" {
            push_rule("MATCH,DIRECT".to_string());
        } else {
            push_rule(format!("MATCH,{GROUP_NODE_SELECT}"));
        }
    } else {
    let mut custom_match_rule: Option<String> = None;
    let mut saw_match = false;
    for ov in [profile_override, global_override].into_iter().flatten() {
        for raw in &ov.prepend_rules {
            for translated in translate_rule_for_mihomo(
                raw,
                &valid_targets,
                &available_providers,
                GROUP_NODE_SELECT,
                input.adblock_enabled,
                input.cn_bypass,
                is_single_mode,
                true,
            ) {
                if translated.starts_with("MATCH,") {
                    if custom_match_rule.is_none() {
                        custom_match_rule = Some(translated);
                    }
                    continue;
                }
                push_rule(translated);
            }
        }
    }

    // User custom rules (highest precedence after safety bypasses and override prepend-rules).
    // Capture the first custom terminal rule (`MATCH` / normalized `FINAL`) so it
    // replaces the default catch-all `MATCH` instead of being silently dropped.
    for raw in input.custom_rules {
        for translated in translate_rule_for_mihomo(
            raw,
            &valid_targets,
            &available_providers,
            GROUP_NODE_SELECT,
            input.adblock_enabled,
            input.cn_bypass,
            is_single_mode,
            true,
        ) {
            if translated.starts_with("MATCH,") {
                if custom_match_rule.is_none() {
                    custom_match_rule = Some(translated);
                }
                continue;
            }
            push_rule(translated);
        }
    }
    let terminal_match_rule =
        custom_match_rule.clone().unwrap_or_else(|| format!("MATCH,{final_target}"));

    let push_override_append_rules =
        |push_rule: &mut dyn FnMut(String), custom_match_rule: &mut Option<String>| {
            let mut global_append_match: Option<String> = None;
            if let Some(ov) = global_override {
                for raw in &ov.append_rules {
                    for translated in translate_rule_for_mihomo(
                        raw,
                        &valid_targets,
                        &available_providers,
                        GROUP_NODE_SELECT,
                        input.adblock_enabled,
                        input.cn_bypass,
                        is_single_mode,
                        true,
                    ) {
                        if translated.starts_with("MATCH,") {
                            if global_append_match.is_none() {
                                global_append_match = Some(translated);
                            }
                            continue;
                        }
                        push_rule(translated);
                    }
                }
            }
            if let Some(ov) = profile_override {
                for raw in &ov.append_rules {
                    for translated in translate_rule_for_mihomo(
                        raw,
                        &valid_targets,
                        &available_providers,
                        GROUP_NODE_SELECT,
                        input.adblock_enabled,
                        input.cn_bypass,
                        is_single_mode,
                        true,
                    ) {
                        if translated.starts_with("MATCH,") {
                            if custom_match_rule.is_none() {
                                *custom_match_rule = Some(translated);
                            }
                            continue;
                        }
                        push_rule(translated);
                    }
                }
            }
            if custom_match_rule.is_none() {
                *custom_match_rule = global_append_match;
            }
        };

    if is_single_mode {
        push_rule("GEOSITE,private,DIRECT".to_string());
        push_rule("GEOIP,PRIVATE,DIRECT,no-resolve".to_string());
        push_rule("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".to_string());
        push_rule("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string());
        push_rule("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string());
        push_rule("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string());
        if input.cn_bypass {
            push_rule("GEOSITE,cn,DIRECT".to_string());
            push_rule("GEOIP,CN,DIRECT,no-resolve".to_string());
        }
        push_override_append_rules(&mut push_rule, &mut custom_match_rule);
        let term = custom_match_rule
            .clone()
            .unwrap_or_else(|| terminal_match_rule.clone());
        push_rule(term);
        saw_match = true;
    } else if let Some(tpl) = input.template {
        if available_providers.contains("lancidr") {
            push_rule("RULE-SET,lancidr,DIRECT,no-resolve".to_string());
        }
        for raw in &tpl.rules {
            if saw_match {
                break;
            }
            for translated in translate_rule_for_mihomo(
                raw,
                &valid_targets,
                &available_providers,
                GROUP_NODE_SELECT,
                input.adblock_enabled,
                input.cn_bypass,
                false,
                false,
            ) {
                if translated.starts_with("MATCH,") {
                    push_override_append_rules(&mut push_rule, &mut custom_match_rule);
                    let term = custom_match_rule.clone().unwrap_or(translated);
                    push_rule(term);
                    saw_match = true;
                    break;
                }
                push_rule(translated);
            }
        }
    } else {
        // Built-in full XBoard rules when server template hasn't synced yet.
        for &raw in DEFAULT_XBOARD_RULES {
            if saw_match {
                break;
            }
            for translated in translate_rule_for_mihomo(
                raw,
                &valid_targets,
                &available_providers,
                GROUP_NODE_SELECT,
                input.adblock_enabled,
                input.cn_bypass,
                false,
                false,
            ) {
                if translated.starts_with("MATCH,") {
                    push_override_append_rules(&mut push_rule, &mut custom_match_rule);
                    let term = custom_match_rule.clone().unwrap_or(translated);
                    push_rule(term);
                    saw_match = true;
                    break;
                }
                push_rule(translated);
            }
        }
    }
    if !saw_match {
        push_override_append_rules(&mut push_rule, &mut custom_match_rule);
        let term = custom_match_rule.unwrap_or(terminal_match_rule);
        push_rule(term);
    }
    } // end else (!compile_daily_direct_or_global_as_rules)

    // Resolve effective advanced runtime tuning values with safe defaults.
    let unified_delay = tuning.map(|t| t.unified_delay).unwrap_or(DEFAULT_UNIFIED_DELAY);
    let tcp_concurrent = tuning
        .map(|t| t.tcp_concurrent)
        .unwrap_or(DEFAULT_TCP_CONCURRENT);
    let log_level = tuning
        .map(|t| t.log_level.as_str())
        .filter(|s| matches!(*s, "debug" | "info" | "warning" | "error" | "silent"))
        .unwrap_or(DEFAULT_LOG_LEVEL);
    let dns_enhanced_mode = if surgical_game_tun_with_proxy {
        // Daily proxy-port (`mixed-port`) resolves domains directly without Fake-IP; keeping
        // `redir-host` prevents Mihomo's surgical Game-Capture TUN from claiming `198.18.0.0/16`
        // or `fc00::/16` away from an upstream LAN/router transparent proxy (ShellCrash).
        "redir-host"
    } else {
        tuning
            .map(|t| t.dns_enhanced_mode.as_str())
            .filter(|s| matches!(*s, "fake-ip" | "redir-host"))
            .unwrap_or(DEFAULT_DNS_ENHANCED_MODE)
    };
    let is_fake_ip = dns_enhanced_mode == "fake-ip";
    let tun_stack_effective = tuning
        .map(|t| t.tun_stack.as_str())
        .filter(|s| matches!(*s, "system" | "gvisor" | "mixed"))
        .unwrap_or_else(|| tun_stack_for_gateway_mode(input.gateway_mode));
    let tun_strict_route = tuning
        .map(|t| t.tun_strict_route)
        .unwrap_or(DEFAULT_TUN_STRICT_ROUTE);
    let game_boost_skip_cidrs: Vec<String> = if game_boost_enabled {
        let mut out = Vec::new();
        if let Some(gb) = effective_game_boost {
            for raw in &gb.cidrs {
                if let Some((canon, _)) =
                    meshharbor_node_core::route_planner::canonicalize_cidr(raw)
                    && !out.iter().any(|c: &String| c.eq_ignore_ascii_case(&canon))
                {
                    out.push(canon);
                }
            }
        }
        // P1-R6-08: Even for process-only Game Boost configs (zero custom CIDRs), ALWAYS include
        // RFC1918/LAN/CGNAT exemptions so `sniffer.skip-dst-address` is emitted alongside `mtu: 1360`.
        for raw in DEFAULT_GAME_BOOST_SNIFFER_SKIP_CIDRS {
            if !out.iter().any(|c: &String| c.eq_ignore_ascii_case(raw)) {
                out.push((*raw).to_string());
            }
        }
        out
    } else {
        Vec::new()
    };
    let base_tun_mtu = tuning
        .map(|t| t.tun_mtu)
        .filter(|m| (MIN_TUN_MTU..=MAX_TUN_MTU).contains(m))
        .unwrap_or(DEFAULT_TUN_MTU);
    let tun_mtu = if game_boost_enabled {
        GAME_BOOST_TUN_MTU
    } else {
        base_tun_mtu
    };
    let is_router_profile = cfg!(feature = "router")
        || input.gateway_mode.eq_ignore_ascii_case("router_mix")
        || super::openwrt_mix::is_openwrt_host();
    let geodata_loader = geodata_loader_for_profile(is_router_profile);

    // ─────────────────────── Emit YAML ───────────────────────
    let mut yaml = String::with_capacity(16 * 1024);
    yaml.push_str("# Auto-generated by MeshHarbor daemon for custom Mihomo (itachi-tls-fallback)\n");
    yaml.push_str(&format!("mixed-port: {mixed_port}\n"));
    let router_mix_tun_mode = is_router_mix && input.tproxy_port == 0;
    if is_router_mix {
        let redir = if input.redir_port > 0 {
            input.redir_port
        } else {
            DEFAULT_REDIR_PORT
        };
        yaml.push_str(&format!("redir-port: {redir}\n"));
        if input.tproxy_port > 0 {
            yaml.push_str(&format!("tproxy-port: {}\n", input.tproxy_port));
        }
        if let Some(mark) = input.routing_mark {
            yaml.push_str(&format!("routing-mark: {mark}\n"));
        }
    }
    yaml.push_str(&format!("allow-lan: {}\n", input.allow_lan));
    yaml.push_str(&format!(
        "bind-address: {}\n",
        if input.allow_lan { "\"*\"" } else { "\"127.0.0.1\"" }
    ));
    yaml.push_str(&format!("mode: {mode}\n"));
    yaml.push_str(&format!("ipv6: {ipv6}\n"));
    yaml.push_str(&format!("unified-delay: {unified_delay}\n"));
    yaml.push_str(&format!("tcp-concurrent: {tcp_concurrent}\n"));
    yaml.push_str(&format!("keep-alive-idle: {DEFAULT_KEEP_ALIVE_IDLE_SECS}\n"));
    yaml.push_str(&format!(
        "keep-alive-interval: {DEFAULT_KEEP_ALIVE_INTERVAL_SECS}\n"
    ));
    yaml.push_str(&format!("log-level: {log_level}\n"));
    yaml.push_str("geodata-mode: true\n");
    yaml.push_str(&format!("geodata-loader: {geodata_loader}\n"));
    yaml.push_str("geox-url:\n");
    yaml.push_str(&format!("  geoip: {}\n", yaml_str(DEFAULT_GEOIP_URL)));
    yaml.push_str(&format!("  geosite: {}\n", yaml_str(DEFAULT_GEOSITE_URL)));
    yaml.push_str(&format!(
        "external-controller: {}\n",
        yaml_str(&format!("127.0.0.1:{}", input.ctrl_port))
    ));
    yaml.push_str(&format!("secret: {}\n", yaml_str(input.ctrl_secret)));
    yaml.push_str(&format!(
        "profile:\n  store-selected: true\n  store-fake-ip: {is_fake_ip}\n"
    ));
    // In-process NTP clock-offset sync (`write-to-system: false`) keeps SS2022 timestamps valid
    // even when the host OS clock drifts, without modifying the OS clock (`P1-1`).
    yaml.push_str("ntp:\n");
    yaml.push_str("  enable: true\n");
    yaml.push_str("  write-to-system: false\n");
    yaml.push_str("  server: \"ntp.aliyun.com\"\n");
    yaml.push_str("  port: 123\n");
    yaml.push_str("  interval: 30\n");

    let overrides_slice = [global_override, profile_override];

    // TUN section:
    // - Full OS TUN when `gateway_mode == "tun"`.
    // - Kernel `xt_TPROXY`-absent `router_mix` (`tproxy_port == 0`): emit ShellCrash-compatible
    //   `utun` (`auto-route: false`, `auto-detect-interface: false`) fed by `mangle` `MARK` + table 100/101.
    if input.gateway_mode.eq_ignore_ascii_case("tun") {
        let excludes = build_tun_exclude_cidrs(
            input.topology,
            input.subscription_profile,
            &overrides_slice,
            input.extra_exclude_ips,
            is_fake_ip && ipv6,
        );
        yaml.push_str("tun:\n");
        yaml.push_str("  enable: true\n");
        yaml.push_str(&format!("  stack: {tun_stack_effective}\n"));
        yaml.push_str(&format!("  strict-route: {tun_strict_route}\n"));
        yaml.push_str(&format!("  mtu: {tun_mtu}\n"));
        yaml.push_str(&format!("  udp-timeout: {DEFAULT_TUN_UDP_TIMEOUT_SECS}\n"));
        yaml.push_str("  auto-route: true\n");
        yaml.push_str("  auto-detect-interface: true\n");
        yaml.push_str("  dns-hijack:\n");
        yaml.push_str("    - \"any:53\"\n");
        yaml.push_str("    - \"tcp://any:53\"\n");
        yaml.push_str("  route-exclude-address:\n");
        for cidr in excludes {
            yaml.push_str(&format!("    - {}\n", yaml_str(&cidr)));
        }
    } else if surgical_game_tun_with_proxy {
        let mut excludes = build_tun_exclude_cidrs(
            input.topology,
            input.subscription_profile,
            &overrides_slice,
            input.extra_exclude_ips,
            false,
        );
        for cidr in ["198.18.0.0/15", "fc00::/16"] {
            if !excludes.iter().any(|c| c.eq_ignore_ascii_case(cidr)) {
                excludes.push(cidr.to_string());
            }
        }
        excludes.sort();
        yaml.push_str("tun:\n");
        yaml.push_str("  enable: true\n");
        yaml.push_str(&format!("  stack: {tun_stack_effective}\n"));
        yaml.push_str("  strict-route: false\n");
        yaml.push_str(&format!("  mtu: {tun_mtu}\n"));
        yaml.push_str(&format!("  udp-timeout: {DEFAULT_TUN_UDP_TIMEOUT_SECS}\n"));
        yaml.push_str("  auto-route: true\n");
        yaml.push_str("  auto-detect-interface: true\n");
        // ZERO dns-hijack: OS keeps its native / router DNS while mixed-port serves System Proxy.
        yaml.push_str("  route-exclude-address:\n");
        for cidr in excludes {
            yaml.push_str(&format!("    - {}\n", yaml_str(&cidr)));
        }
    } else if router_mix_tun_mode {
        yaml.push_str("tun:\n");
        yaml.push_str("  enable: true\n");
        yaml.push_str(&format!("  stack: {tun_stack_effective}\n"));
        yaml.push_str("  device: utun\n");
        yaml.push_str("  auto-route: false\n");
        yaml.push_str("  auto-detect-interface: false\n");
    }

    // Merge validated `hosts:` and safe `dns:` keys (global override first, per-profile overrides).
    let mut merged_hosts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut merged_ns_policy: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut merged_use_hosts: Option<bool> = None;
    let mut merged_respect_rules: Option<bool> = None;
    for ov in [global_override, profile_override].into_iter().flatten() {
        for (domain, ips) in &ov.hosts {
            merged_hosts.insert(domain.clone(), ips.clone());
        }
        for (pat, servers) in &ov.dns.nameserver_policy {
            merged_ns_policy.insert(pat.clone(), servers.clone());
        }
        if let Some(uh) = ov.dns.use_hosts {
            merged_use_hosts = Some(uh);
        }
        if let Some(rr) = ov.dns.respect_rules {
            merged_respect_rules = Some(rr);
        }
    }
    if !merged_hosts.is_empty() {
        yaml.push_str("hosts:\n");
        for (domain, ips) in &merged_hosts {
            if ips.len() == 1 {
                yaml.push_str(&format!(
                    "  {}: {}\n",
                    yaml_str(domain),
                    yaml_str(&ips[0])
                ));
            } else {
                yaml.push_str(&format!("  {}:\n", yaml_str(domain)));
                for ip in ips {
                    yaml.push_str(&format!("    - {}\n", yaml_str(ip)));
                }
            }
        }
    }

    // DNS section (Fake-IP or Redir-Host with MeshHarbor control-plane / internal filters).
    let fake_ip_filters = build_fake_ip_filters(
        input.topology,
        input.subscription_profile,
        &overrides_slice,
        tuning.and_then(|t| t.dns_fake_ip_filter.as_deref()),
    );
    yaml.push_str("dns:\n");
    yaml.push_str("  enable: true\n");
    if is_router_mix && input.dns_port > 0 {
        yaml.push_str(&format!(
            "  listen: {}\n",
            yaml_str(&format!(":{}", input.dns_port))
        ));
    }
    yaml.push_str(&format!("  ipv6: {ipv6}\n"));
    yaml.push_str(&format!("  enhanced-mode: {dns_enhanced_mode}\n"));
    if is_fake_ip {
        yaml.push_str("  fake-ip-range: 198.18.0.1/16\n");
        if ipv6 {
            yaml.push_str("  fake-ip-range6: fc00::/16\n");
        }
    } else if surgical_game_tun_with_proxy {
        // Mihomo v1.19.32 `parseTun` derives the surgical Meta TUN adapter IPv4 /30 from
        // `dns.fake-ip-range` even under `enhanced-mode: redir-host`.
        yaml.push_str("  fake-ip-range: 192.0.2.1/30\n");
    }
    let effective_use_hosts = if !merged_hosts.is_empty() {
        Some(true)
    } else {
        merged_use_hosts
    };
    if let Some(use_hosts) = effective_use_hosts {
        yaml.push_str(&format!("  use-hosts: {use_hosts}\n"));
    }
    if let Some(respect_rules) = merged_respect_rules {
        yaml.push_str(&format!("  respect-rules: {respect_rules}\n"));
    }
    yaml.push_str("  default-nameserver:\n");
    yaml.push_str("    - 223.5.5.5\n");
    yaml.push_str("    - 119.29.29.29\n");
    // Proxy server hostnames ALWAYS resolve via independently reachable CN DoH
    // (`doh.pub` / `alidns`) so proxy-routed fallback DNS never forms a bootstrap cycle.
    yaml.push_str("  proxy-server-nameserver:\n");
    yaml.push_str("    - \"https://doh.pub/dns-query\"\n");
    yaml.push_str("    - \"https://dns.alidns.com/dns-query\"\n");
    yaml.push_str("  nameserver:\n");
    if let Some(custom_ns) = tuning
        .and_then(|t| t.dns_nameservers.as_deref())
        .filter(|list| !list.is_empty())
    {
        for ns in custom_ns {
            yaml.push_str(&format!("    - {}\n", yaml_str(ns)));
        }
    } else {
        yaml.push_str("    - \"https://doh.pub/dns-query\"\n");
        yaml.push_str("    - \"https://dns.alidns.com/dns-query\"\n");
    }
    // Resolve fallback proxy selector AFTER all proxy & group overrides are composed/validated.
    let fallback_proxy_group = resolve_dns_fallback_proxy_group(&groups, &proxy_names_set);
    let effective_fallback: Option<Vec<String>> =
        match tuning.and_then(|t| t.dns_fallback.as_ref()) {
            Some(list) if list.is_empty() => None,
            Some(list) => Some(
                list.iter()
                    .map(|url| {
                        let u = url.trim();
                        if u.contains('#') {
                            u.to_string()
                        } else if let Some(pg) = fallback_proxy_group {
                            format!("{u}#{pg}")
                        } else {
                            u.to_string()
                        }
                    })
                    .collect(),
            ),
            None => Some(
                [
                    "https://1.1.1.1/dns-query",
                    "https://8.8.8.8/dns-query",
                ]
                .into_iter()
                .map(|u| match fallback_proxy_group {
                    Some(pg) => format!("{u}#{pg}"),
                    None => u.to_string(),
                })
                .collect(),
            ),
        };
    if let Some(fb_urls) = effective_fallback {
        yaml.push_str("  fallback:\n");
        for url in fb_urls {
            yaml.push_str(&format!("    - {}\n", yaml_str(&url)));
        }
        yaml.push_str("  fallback-filter:\n");
        yaml.push_str("    geoip: true\n");
        yaml.push_str("    geoip-code: CN\n");
        yaml.push_str("    ipcidr:\n");
        yaml.push_str("      - 240.0.0.0/4\n");
        yaml.push_str("      - 0.0.0.0/32\n");
    }
    if is_fake_ip {
        yaml.push_str("  fake-ip-filter:\n");
        for pat in fake_ip_filters {
            yaml.push_str(&format!("    - {}\n", yaml_str(&pat)));
        }
    }
    if !merged_ns_policy.is_empty() {
        yaml.push_str("  nameserver-policy:\n");
        for (pat, servers) in &merged_ns_policy {
            if servers.len() == 1 {
                yaml.push_str(&format!(
                    "    {}: {}\n",
                    yaml_str(pat),
                    yaml_str(&servers[0])
                ));
            } else {
                yaml.push_str(&format!("    {}:\n", yaml_str(pat)));
                for srv in servers {
                    yaml.push_str(&format!("      - {}\n", yaml_str(srv)));
                }
            }
        }
    }

    // Sniffer exclusions for configured Game Boost CIDRs so latency-sensitive game flows
    // bypass protocol sniffing overhead (placed BEFORE `tls-fallback:` to preserve layout).
    if !game_boost_skip_cidrs.is_empty() {
        yaml.push_str("sniffer:\n");
        yaml.push_str("  enable: true\n");
        yaml.push_str("  override-destination: false\n");
        yaml.push_str("  sniff:\n");
        yaml.push_str("    HTTP:\n");
        yaml.push_str("      ports: [80, 8080-8880]\n");
        yaml.push_str("    TLS:\n");
        yaml.push_str("      ports: [443, 8443]\n");
        yaml.push_str("    QUIC:\n");
        yaml.push_str("      ports: [443, 8443]\n");
        yaml.push_str("  skip-dst-address:\n");
        for cidr in &game_boost_skip_cidrs {
            yaml.push_str(&format!("    - {}\n", yaml_str(cidr)));
        }
    }

    // `tls-fallback` strictly in Smart Groups mode (only on `🐟 漏网之鱼`).
    let tls_fallback_enabled = tls_fallback_val.is_some();
    if let Some(ref tf) = tls_fallback_val {
        yaml.push_str("tls-fallback:\n");
        emit_json_as_yaml(&mut yaml, tf, 2);
    }

    // `rule-providers` in Smart Groups mode when present (server template OR canonical XBoard defaults).
    if let Some(ref rp) = effective_rule_providers {
        yaml.push_str("rule-providers:\n");
        emit_json_as_yaml(&mut yaml, rp, 2);
    }

    // `proxies`: primary path renders direct native Mihomo protocols (SS2022, VLESS-REALITY,
    // external VMess/Trojan/Hysteria2/SS/etc.); legacy fallback uses authenticated Loopback Smart-Bridge.
    // Hidden `__mh_game_accel__` loopback SOCKS5-UDP outbound is appended strictly in YAML here
    // and NEVER exposed in `proxy_names`, `rendered_outbounds`, or `proxy-groups`.
    if proxies.is_empty() && hidden_game_adapter.is_none() {
        yaml.push_str("proxies: []\n");
    } else {
        yaml.push_str("proxies:\n");
        for p in &proxies {
            emit_rendered_proxy_yaml(&mut yaml, p, input.bridge_port, input.bridge_secret);
        }
        if let Some(adapter) = hidden_game_adapter {
            emit_hidden_game_accel_proxy_yaml(&mut yaml, adapter);
        }
    }

    // `proxy-groups`
    yaml.push_str("proxy-groups:\n");
    for g in &groups {
        yaml.push_str(&format!("  - name: {}\n", yaml_str(&g.name)));
        yaml.push_str(&format!("    type: {}\n", g.kind));
        if let Some(ref url) = g.url {
            yaml.push_str(&format!("    url: {}\n", yaml_str(url)));
        }
        if let Some(interval) = g.interval {
            yaml.push_str(&format!("    interval: {interval}\n"));
        }
        if let Some(tol) = g.tolerance {
            yaml.push_str(&format!("    tolerance: {tol}\n"));
        }
        if let Some(ref strat) = g.strategy {
            yaml.push_str(&format!("    strategy: {strat}\n"));
        }
        if g.lazy {
            yaml.push_str("    lazy: true\n");
        }
        yaml.push_str("    proxies:\n");
        for m in &g.proxies {
            yaml.push_str(&format!("      - {}\n", yaml_str(m)));
        }
    }

    // `rules`
    yaml.push_str("rules:\n");
    for r in &effective_rules {
        yaml.push_str(&format!("  - {}\n", yaml_str(r)));
    }

    let rendered_groups: Vec<RenderedGroupSummary> = groups
        .iter()
        .map(|g| RenderedGroupSummary {
            name: g.name.clone(),
            kind: g.kind,
            proxies: g.proxies.clone(),
            default_selected: g.default_selected.clone(),
        })
        .collect();
    let rendered_outbounds: Vec<RenderedOutboundSummary> = proxies
        .iter()
        .map(|p| RenderedOutboundSummary {
            name: p.name.clone(),
            protocol: protocol_display_name(&p.transport),
        })
        .collect();

    let auto_protocol_candidates = proxies
        .iter()
        .filter_map(|p| p.auto_candidate.clone())
        .collect();

    MihomoRenderedConfig {
        yaml,
        tls_fallback_enabled,
        effective_rules,
        proxy_names: proxy_names_vec,
        group_names: group_names_vec,
        rendered_groups,
        rendered_outbounds,
        uses_legacy_bridge,
        game_only_mode: false,
        hidden_game_accel_emitted,
        rendered_game_accel_adapter: hidden_game_adapter.map(|a| (a.socks5_port, a.adapter_gen)),
        unresolved_pinned_game_target,
        tun_enabled: input.gateway_mode.eq_ignore_ascii_case("tun")
            || surgical_game_tun_with_proxy
            || router_mix_tun_mode,
        tun_extra_exclude_ips: input.extra_exclude_ips.to_vec(),
        auto_protocol_candidates,
    }
}

fn emit_transport_opts_yaml(
    yaml: &mut String,
    network: &str,
    ws_path: Option<&str>,
    ws_host: Option<&str>,
    grpc_service_name: Option<&str>,
) {
    if network.eq_ignore_ascii_case("ws") {
        let path = ws_path.filter(|s| !s.is_empty()).unwrap_or("/");
        yaml.push_str("    ws-opts:\n");
        yaml.push_str(&format!("      path: {}\n", yaml_str(path)));
        if let Some(h) = ws_host.filter(|s| !s.is_empty()) {
            yaml.push_str("      headers:\n");
            yaml.push_str(&format!("        Host: {}\n", yaml_str(h)));
        }
    } else if network.eq_ignore_ascii_case("grpc")
        && let Some(svc) = grpc_service_name.filter(|s| !s.is_empty())
    {
        yaml.push_str("    grpc-opts:\n");
        yaml.push_str(&format!("      grpc-service-name: {}\n", yaml_str(svc)));
    }
}

fn emit_alpn_yaml(yaml: &mut String, alpn: &[String]) {
    if alpn.is_empty() {
        return;
    }
    yaml.push_str("    alpn:\n");
    for a in alpn {
        yaml.push_str(&format!("      - {}\n", yaml_str(a)));
    }
}

fn emit_rendered_proxy_yaml(
    yaml: &mut String,
    p: &RenderedProxy,
    bridge_port: u16,
    bridge_secret: &str,
) {
    match &p.transport {
        RenderedProxyTransport::LegacyBridge { node_id } => {
            yaml.push_str(&format!("  - name: {}\n", yaml_str(&p.name)));
            yaml.push_str("    type: socks5\n");
            yaml.push_str("    server: \"127.0.0.1\"\n");
            yaml.push_str(&format!("    port: {bridge_port}\n"));
            yaml.push_str(&format!("    username: {}\n", yaml_str(node_id)));
            yaml.push_str(&format!("    password: {}\n", yaml_str(bridge_secret)));
            yaml.push_str("    udp: true\n");
        }
        RenderedProxyTransport::Native {
            server,
            port,
            protocol,
        } => match protocol {
            NormalizedProxyProtocol::Ss2022 {
                cipher,
                server_psk_b64,
                user_psk_b64,
            } => {
                let password = format!("{server_psk_b64}:{user_psk_b64}");
                yaml.push_str(&format!("  - name: {}\n", yaml_str(&p.name)));
                yaml.push_str("    type: ss\n");
                yaml.push_str(&format!("    server: {}\n", yaml_str(server)));
                yaml.push_str(&format!("    port: {port}\n"));
                yaml.push_str(&format!("    cipher: {}\n", yaml_str(cipher)));
                yaml.push_str(&format!("    password: {}\n", yaml_str(&password)));
                yaml.push_str("    udp: true\n");
            }
            NormalizedProxyProtocol::Shadowsocks {
                cipher,
                password,
                udp,
                plugin,
                plugin_opts,
            } => {
                yaml.push_str(&format!("  - name: {}\n", yaml_str(&p.name)));
                yaml.push_str("    type: ss\n");
                yaml.push_str(&format!("    server: {}\n", yaml_str(server)));
                yaml.push_str(&format!("    port: {port}\n"));
                yaml.push_str(&format!("    cipher: {}\n", yaml_str(cipher)));
                yaml.push_str(&format!("    password: {}\n", yaml_str(password)));
                yaml.push_str(&format!("    udp: {udp}\n"));
                if let Some(pl) = plugin.as_deref().filter(|s| !s.is_empty()) {
                    yaml.push_str(&format!("    plugin: {}\n", yaml_str(pl)));
                    if !plugin_opts.is_empty() {
                        let map: serde_json::Map<String, serde_json::Value> = plugin_opts
                            .iter()
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect();
                        yaml.push_str("    plugin-opts:\n");
                        emit_json_as_yaml(yaml, &serde_json::Value::Object(map), 6);
                    }
                }
            }
            NormalizedProxyProtocol::VlessReality {
                uuid,
                sni,
                public_key,
                short_id,
                vision,
                fingerprint,
                network,
                ws_path,
                ws_host,
                grpc_service_name,
            } => {
                let fp = if fingerprint.trim().is_empty() {
                    "chrome"
                } else {
                    fingerprint.trim()
                };
                let net = if network.trim().is_empty() {
                    "tcp"
                } else {
                    network.trim()
                };
                yaml.push_str(&format!("  - name: {}\n", yaml_str(&p.name)));
                yaml.push_str("    type: vless\n");
                yaml.push_str(&format!("    server: {}\n", yaml_str(server)));
                yaml.push_str(&format!("    port: {port}\n"));
                yaml.push_str(&format!("    uuid: {}\n", yaml_str(uuid)));
                yaml.push_str(&format!("    network: {}\n", yaml_str(net)));
                yaml.push_str("    tls: true\n");
                yaml.push_str("    udp: true\n");
                yaml.push_str(&format!("    servername: {}\n", yaml_str(sni)));
                yaml.push_str(&format!("    client-fingerprint: {}\n", yaml_str(fp)));
                if *vision {
                    yaml.push_str("    flow: \"xtls-rprx-vision\"\n");
                }
                yaml.push_str("    reality-opts:\n");
                yaml.push_str(&format!("      public-key: {}\n", yaml_str(public_key)));
                yaml.push_str(&format!("      short-id: {}\n", yaml_str(short_id)));
                emit_transport_opts_yaml(
                    yaml,
                    net,
                    ws_path.as_deref(),
                    ws_host.as_deref(),
                    grpc_service_name.as_deref(),
                );
            }
            NormalizedProxyProtocol::Vless {
                uuid,
                tls,
                sni,
                flow,
                fingerprint,
                skip_cert_verify,
                network,
                ws_path,
                ws_host,
                grpc_service_name,
                alpn,
            } => {
                let net = if network.trim().is_empty() {
                    "tcp"
                } else {
                    network.trim()
                };
                yaml.push_str(&format!("  - name: {}\n", yaml_str(&p.name)));
                yaml.push_str("    type: vless\n");
                yaml.push_str(&format!("    server: {}\n", yaml_str(server)));
                yaml.push_str(&format!("    port: {port}\n"));
                yaml.push_str(&format!("    uuid: {}\n", yaml_str(uuid)));
                yaml.push_str(&format!("    network: {}\n", yaml_str(net)));
                yaml.push_str(&format!("    tls: {tls}\n"));
                yaml.push_str("    udp: true\n");
                if let Some(s) = sni.as_deref().filter(|s| !s.is_empty()) {
                    yaml.push_str(&format!("    servername: {}\n", yaml_str(s)));
                }
                if let Some(f) = flow.as_deref().filter(|s| !s.is_empty()) {
                    yaml.push_str(&format!("    flow: {}\n", yaml_str(f)));
                }
                if let Some(fp) = fingerprint.as_deref().filter(|s| !s.is_empty()) {
                    yaml.push_str(&format!("    client-fingerprint: {}\n", yaml_str(fp)));
                }
                if *skip_cert_verify {
                    yaml.push_str("    skip-cert-verify: true\n");
                }
                emit_alpn_yaml(yaml, alpn);
                emit_transport_opts_yaml(
                    yaml,
                    net,
                    ws_path.as_deref(),
                    ws_host.as_deref(),
                    grpc_service_name.as_deref(),
                );
            }
            NormalizedProxyProtocol::Vmess {
                uuid,
                alter_id,
                cipher,
                tls,
                sni,
                skip_cert_verify,
                network,
                ws_path,
                ws_host,
                grpc_service_name,
            } => {
                let net = if network.trim().is_empty() {
                    "tcp"
                } else {
                    network.trim()
                };
                yaml.push_str(&format!("  - name: {}\n", yaml_str(&p.name)));
                yaml.push_str("    type: vmess\n");
                yaml.push_str(&format!("    server: {}\n", yaml_str(server)));
                yaml.push_str(&format!("    port: {port}\n"));
                yaml.push_str(&format!("    uuid: {}\n", yaml_str(uuid)));
                yaml.push_str(&format!("    alterId: {alter_id}\n"));
                yaml.push_str(&format!("    cipher: {}\n", yaml_str(cipher)));
                yaml.push_str(&format!("    tls: {tls}\n"));
                yaml.push_str("    udp: true\n");
                yaml.push_str(&format!("    network: {}\n", yaml_str(net)));
                if let Some(s) = sni.as_deref().filter(|s| !s.is_empty()) {
                    yaml.push_str(&format!("    servername: {}\n", yaml_str(s)));
                }
                if *skip_cert_verify {
                    yaml.push_str("    skip-cert-verify: true\n");
                }
                emit_transport_opts_yaml(
                    yaml,
                    net,
                    ws_path.as_deref(),
                    ws_host.as_deref(),
                    grpc_service_name.as_deref(),
                );
            }
            NormalizedProxyProtocol::Trojan {
                password,
                sni,
                skip_cert_verify,
                fingerprint,
                alpn,
                network,
                ws_path,
                ws_host,
                grpc_service_name,
            } => {
                let net = if network.trim().is_empty() {
                    "tcp"
                } else {
                    network.trim()
                };
                yaml.push_str(&format!("  - name: {}\n", yaml_str(&p.name)));
                yaml.push_str("    type: trojan\n");
                yaml.push_str(&format!("    server: {}\n", yaml_str(server)));
                yaml.push_str(&format!("    port: {port}\n"));
                yaml.push_str(&format!("    password: {}\n", yaml_str(password)));
                yaml.push_str("    udp: true\n");
                if net != "tcp" {
                    yaml.push_str(&format!("    network: {}\n", yaml_str(net)));
                }
                if let Some(s) = sni.as_deref().filter(|s| !s.is_empty()) {
                    yaml.push_str(&format!("    sni: {}\n", yaml_str(s)));
                }
                if *skip_cert_verify {
                    yaml.push_str("    skip-cert-verify: true\n");
                }
                if let Some(fp) = fingerprint.as_deref().filter(|s| !s.is_empty()) {
                    yaml.push_str(&format!("    client-fingerprint: {}\n", yaml_str(fp)));
                }
                emit_alpn_yaml(yaml, alpn);
                emit_transport_opts_yaml(
                    yaml,
                    net,
                    ws_path.as_deref(),
                    ws_host.as_deref(),
                    grpc_service_name.as_deref(),
                );
            }
            NormalizedProxyProtocol::Hysteria2 {
                password,
                sni,
                skip_cert_verify,
                obfs,
                obfs_password,
                alpn,
                ports,
            } => {
                yaml.push_str(&format!("  - name: {}\n", yaml_str(&p.name)));
                yaml.push_str("    type: hysteria2\n");
                yaml.push_str(&format!("    server: {}\n", yaml_str(server)));
                yaml.push_str(&format!("    port: {port}\n"));
                yaml.push_str(&format!("    password: {}\n", yaml_str(password)));
                if let Some(s) = sni.as_deref().filter(|s| !s.is_empty()) {
                    yaml.push_str(&format!("    sni: {}\n", yaml_str(s)));
                }
                if *skip_cert_verify {
                    yaml.push_str("    skip-cert-verify: true\n");
                }
                if let Some(o) = obfs.as_deref().filter(|s| !s.is_empty()) {
                    yaml.push_str(&format!("    obfs: {}\n", yaml_str(o)));
                }
                if let Some(opw) = obfs_password.as_deref().filter(|s| !s.is_empty()) {
                    yaml.push_str(&format!("    obfs-password: {}\n", yaml_str(opw)));
                }
                if let Some(pt) = ports.as_deref().filter(|s| !s.is_empty()) {
                    yaml.push_str(&format!("    ports: {}\n", yaml_str(pt)));
                }
                emit_alpn_yaml(yaml, alpn);
            }
            NormalizedProxyProtocol::GenericClash { proxy_type, fields } => {
                yaml.push_str(&format!("  - name: {}\n", yaml_str(&p.name)));
                yaml.push_str(&format!("    type: {}\n", yaml_str(proxy_type)));
                yaml.push_str(&format!("    server: {}\n", yaml_str(server)));
                yaml.push_str(&format!("    port: {port}\n"));
                if !fields.is_empty() {
                    let map: serde_json::Map<String, serde_json::Value> = fields
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    emit_json_as_yaml(yaml, &serde_json::Value::Object(map), 4);
                }
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_vpn_core::templates::VpnTemplateGroupDef;
    use meshharbor_vpn_core::topology::{
        AdminTransitPolicy, VpnEntryNodeInfo, VpnExitNodeInfo, VpnProtocolEndpoint,
    };

    fn sample_topo() -> VpnTopologySnapshot {
        VpnTopologySnapshot {
            tenant_id: "t-mihomo".into(),
            visible_exits: vec![
                VpnExitNodeInfo {
                    node_id: "exit-hk-1".into(),
                    name: "HK-BGP-01".into(),
                    overlay_ip: "100.64.0.10".into(),
                    flow_port: 18443,
                    region_code: "HK".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(22),
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
                VpnExitNodeInfo {
                    node_id: "exit-jp-1".into(),
                    name: "JP-TYO-01".into(),
                    overlay_ip: "100.64.0.11".into(),
                    flow_port: 18443,
                    region_code: "JP".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(45),
                    supports_ipv6: true,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
                VpnExitNodeInfo {
                    node_id: "exit-us-1".into(),
                    name: "US-LAX-01".into(),
                    overlay_ip: "100.64.0.12".into(),
                    flow_port: 18443,
                    region_code: "US".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(135),
                    supports_ipv6: true,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
            ],
            granted_entries: vec![VpnEntryNodeInfo {
                node_id: "entry-sz-1".into(),
                name: "SZ-IEPL".into(),
                overlay_ip: "100.64.0.20".into(),
                flow_port: 18443,
                region_code: "CN".into(),
                online: true,
                rtt_ms: Some(15),
                endpoints: vec![VpnProtocolEndpoint {
                    protocol: "vless-reality".into(),
                    host: "198.51.100.20".into(),
                    port: 14443,
                    sni: Some("www.cloudflare.com".into()),
                    public_key: None,
                    short_id: None,
                    server_ipsk_b64: None,
                    obfs: None,
                    obfs_password: None,
                    alpn: vec![],
                    skip_cert_verify: false,
                    supports_ipv6: false,
                    supports_udp: true,
                }],
                schedule_hint: Default::default(),
            }],
            allow_direct_exit: true,
            transit_policy: AdminTransitPolicy::default(),
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x11u8; 32],
            credential_rev: 1,
            control_plane_hosts: vec!["www.itachi.fans".into()],
            transport_bypass_ips: vec!["203.0.113.10".into(), "198.51.100.20".into()],
            mesh_subnet_cidrs: vec![],
            client_region_code: Some("CN".into()),
        }
    }

    fn sample_xboard_template() -> VpnTemplatePayload {
        let groups = vec![
            VpnTemplateGroupDef {
                name: "OpenAI · ChatGPT".into(),
                category: "ai".into(),
                default_target: "🇺🇸 美国".into(),
                preferred_candidates: vec![
                    "🇺🇸 美国".into(),
                    "🇯🇵 日本".into(),
                    "🇸🇬 新加坡".into(), // Empty region -> MUST be pruned!
                    GROUP_NODE_SELECT.into(),
                ],
                offer_direct: false,
                offer_reject: false,
                manual_only: false,
            },
            VpnTemplateGroupDef {
                name: "🔐 共享认证".into(),
                category: "service".into(),
                default_target: "DIRECT".into(),
                preferred_candidates: vec!["DIRECT".into()],
                offer_direct: true,
                offer_reject: false,
                manual_only: true,
            },
        ];
        let rules = vec![
            "DOMAIN-GLOB,+.apiproxy-device-prod-nlb-?*.amazonaws.com,OpenAI · ChatGPT".into(),
            "GEOSITE,openai,OpenAI · ChatGPT".into(),
            "GEOSITE,category-ads-all,🛡 广告拦截".into(),
            "GEOSITE,cn,🧭 国内优先".into(),
            "GEOIP,CN,🧭 国内优先,no-resolve".into(),
            "MATCH,🐟 漏网之鱼".into(),
        ];
        let rule_providers = Some(serde_json::json!({
            "rs-openai": {
                "type": "http",
                "behavior": "domain",
                "format": "yaml",
                "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/openai.yaml",
                "interval": 86400,
                "path": "./ruleset/maintained/openai.yaml"
            },
            "reject": {
                "type": "http",
                "behavior": "domain",
                "format": "yaml",
                "url": "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@6e1dd2b65afd34dc2bd3efbfcff9e4bd3f0c7d06/reject.txt",
                "interval": 86400,
                "path": "./ruleset/loyalsoldier/reject.txt"
            },
            "rs-cn": {
                "type": "http",
                "behavior": "domain",
                "format": "yaml",
                "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@1852a7d214920d77c753293c49eb26a996e52081/geo/geosite/cn.yaml",
                "interval": 86400,
                "path": "./ruleset/maintained/cn.yaml"
            },
            "cncidr": {
                "type": "http",
                "behavior": "ipcidr",
                "format": "yaml",
                "url": "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@6e1dd2b65afd34dc2bd3efbfcff9e4bd3f0c7d06/cncidr.txt",
                "interval": 86400,
                "path": "./ruleset/loyalsoldier/cncidr.txt"
            }
        }));
        let tls_fallback = Some(serde_json::json!({
            "enable": true,
            "hedge-base": "500ms",
            "max-hedges-per-source": 32,
            "max-hedges-in-flight": 128,
            "family-affinity-ttl": "10m",
            "max-family-affinities": 256,
            "profiles": {
                "🐟 漏网之鱼": { "mode": "direct-race-proxies" },
                "OpenAI · ChatGPT": { "mode": "direct-race-proxies" } // MUST be stripped!
            }
        }));
        let sha256 = VpnTemplatePayload::compute_sha256_full(
            "xboard",
            &groups,
            &rules,
            rule_providers.as_ref(),
            tls_fallback.as_ref(),
        );
        VpnTemplatePayload {
            id: "xboard".into(),
            name: "XBoard".into(),
            description: "test".into(),
            sha256,
            updated_at: None,
            groups,
            rules,
            rule_providers,
            tls_fallback,
        }
    }

    #[test]
    fn renders_single_and_xboard_configs_with_strict_invariants_and_tun_excludes() {
        let topo = sample_topo();
        let tpl = sample_xboard_template();

        // 1. Single (`none`) mode: NO tls-fallback, NO rule-providers, clean 2 groups, TUN excludes present!
        let single = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "tun",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: false,
            template_preset: "none",
            custom_rules: &["DOMAIN,custom.example.com,🚀 节点选择".into()],
            topology: Some(&topo),
            subscription_profile: None,
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &["1.2.3.4".into()],
        });
        assert!(!single.tls_fallback_enabled);
        assert!(!single.yaml.contains("tls-fallback:"));
        assert!(!single.yaml.contains("rule-providers:"));
        assert_eq!(
            single.group_names,
            vec![GROUP_NODE_SELECT.to_string(), GROUP_AUTO_SELECT.to_string()]
        );
        assert!(single.yaml.contains("tun:\n  enable: true\n  stack: mixed\n"));
        assert!(single.yaml.contains("\"::1/128\""));
        assert!(single.yaml.contains("\"127.0.0.0/8\""));
        assert!(single.yaml.contains("\"100.64.0.10/32\""));
        assert!(single.yaml.contains("\"100.64.0.20/32\""));
        assert!(
            !single.yaml.contains("    - \"100.64.0.0/10\""),
            "TUN route-exclude-address must never blindly exclude entire 100.64.0.0/10 CGNAT"
        );
        assert!(single.yaml.contains("\"fd72:6f6f:6d6c::/48\""));
        assert!(single.yaml.contains("\"198.51.100.20/32\""));
        assert!(single.yaml.contains("\"203.0.113.10/32\""));
        assert!(single.yaml.contains("\"1.2.3.4/32\""));
        assert_eq!(tun_stack_for_gateway_mode("tun"), "mixed");
        assert_eq!(tun_stack_for_gateway_mode("router_mix"), "system");
        assert!(single.yaml.contains("DOMAIN-SUFFIX,itachi.fans,DIRECT"));
        assert!(single.yaml.contains("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve"));
        assert!(single.effective_rules.last().unwrap() == &format!("MATCH,{GROUP_NODE_SELECT}"));

        // 2. Smart Groups (`xboard`) mode: tls-fallback strictly on `🐟 漏网之鱼`,
        //    empty region `🇸🇬 新加坡` pruned, `DOMAIN-GLOB` converted to `DOMAIN-WILDCARD`,
        //    `GEOSITE,openai` mapped to pinned `RULE-SET,rs-openai`!
        let xboard = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: true,
            ipv6_policy: "dual_stack",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "xboard",
            custom_rules: &[],
            topology: Some(&topo),
            subscription_profile: None,
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert!(xboard.tls_fallback_enabled);
        assert!(xboard.yaml.contains("tls-fallback:"));
        assert!(xboard.yaml.contains("rule-providers:"));
        assert!(!xboard.yaml.contains("tun:\n"));
        assert!(!xboard.yaml.contains("🇸🇬 新加坡"));
        assert!(!xboard.yaml.contains("DOMAIN-GLOB"));
        assert!(xboard.yaml.contains("DOMAIN-WILDCARD,apiproxy-device-prod-nlb-?*.amazonaws.com"));
        assert!(xboard.yaml.contains("RULE-SET,rs-openai,OpenAI · ChatGPT"));
        assert!(xboard.yaml.contains("RULE-SET,reject,🛡 广告拦截"));
        assert!(xboard.yaml.contains("RULE-SET,cncidr,🧭 国内优先,no-resolve"));
        assert!(xboard.yaml.contains("username: \"exit-hk-1\""));
        assert!(xboard.yaml.contains("password: \"secret-bridge\""));
        // Verify tls-fallback block ONLY contains `🐟 漏网之鱼`, NOT `OpenAI · ChatGPT`!
        let tf_section = xboard
            .yaml
            .split("tls-fallback:\n")
            .nth(1)
            .unwrap()
            .split("rule-providers:\n")
            .next()
            .unwrap();
        assert!(tf_section.contains(GROUP_FINAL));
        assert!(tf_section.contains("direct-race-proxies"));
        assert!(
            !tf_section.contains("OpenAI · ChatGPT"),
            "tls-fallback must NEVER target named service groups"
        );
    }

    #[test]
    fn adblock_disabled_preserves_user_custom_reject_rules_while_filtering_template_adblock() {
        let topo = sample_topo();
        let mut tpl = sample_xboard_template();
        tpl.rules
            .insert(2, "DOMAIN-SUFFIX,tpl-ad.example.com,REJECT".into());

        let custom = ["DOMAIN-SUFFIX,ads.mytest.com,REJECT".to_string()];

        // Smart Groups (`xboard`) mode with adblock_enabled = false:
        // template adblock rules are stripped, but user custom REJECT survives!
        let xboard = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: false,
            template_preset: "xboard",
            custom_rules: &custom,
            topology: Some(&topo),
            subscription_profile: None,
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert!(
            xboard
                .effective_rules
                .iter()
                .any(|r| r == "DOMAIN-SUFFIX,ads.mytest.com,REJECT"),
            "custom REJECT rule must survive when adblock_enabled == false: {:?}",
            xboard.effective_rules
        );
        assert!(
            !xboard
                .effective_rules
                .iter()
                .any(|r| r.contains("tpl-ad.example.com") || r.contains(GROUP_ADBLOCK)),
            "template adblock rules must be stripped when adblock_enabled == false: {:?}",
            xboard.effective_rules
        );

        // Single (`none`) mode with adblock_enabled = false: custom REJECT also survives!
        let single = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: false,
            template_preset: "none",
            custom_rules: &custom,
            topology: Some(&topo),
            subscription_profile: None,
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert!(
            single
                .effective_rules
                .iter()
                .any(|r| r == "DOMAIN-SUFFIX,ads.mytest.com,REJECT"),
            "custom REJECT rule must survive in none mode when adblock_enabled == false"
        );
    }

    #[test]
    fn custom_match_and_final_rules_normalize_and_honor_first_terminal_rule() {
        let topo = sample_topo();
        let tpl = sample_xboard_template();

        // 1. Smart Groups (`xboard`) with custom `FINAL,DIRECT` followed by `MATCH,REJECT`:
        //    normalizes `FINAL` -> `MATCH`, honors ONLY the first custom terminal rule,
        //    preserves template rules ahead of it, and emits strictly one `MATCH,` rule.
        let xboard_final = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "xboard",
            custom_rules: &[
                "DOMAIN-SUFFIX,corp.example.com,DIRECT".into(),
                "FINAL,DIRECT".into(),
                "MATCH,REJECT".into(),
            ],
            topology: Some(&topo),
            subscription_profile: None,
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert_eq!(
            xboard_final.effective_rules.last().map(String::as_str),
            Some("MATCH,DIRECT"),
            "first custom FINAL rule must normalize to MATCH and replace default catch-all: {:?}",
            xboard_final.effective_rules
        );
        assert_eq!(
            xboard_final
                .effective_rules
                .iter()
                .filter(|r| r.starts_with("MATCH,"))
                .count(),
            1,
            "rendered config must contain strictly one terminal MATCH rule"
        );
        assert!(
            xboard_final
                .effective_rules
                .iter()
                .any(|r| r == "RULE-SET,rs-openai,OpenAI · ChatGPT"),
            "template service rules must remain ahead of the custom terminal MATCH rule"
        );
        assert!(!xboard_final.yaml.contains("FINAL,"));
        assert!(xboard_final.yaml.contains("\"MATCH,DIRECT\""));

        // 2. Single (`none`) mode with `MATCH,REJECT` even when `adblock_enabled == false`,
        //    plus malformed `FINAL,` ignored before the valid `MATCH,REJECT`.
        let single_match = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: false,
            template_preset: "none",
            custom_rules: &[
                "FINAL,".into(),
                "MATCH,DIRECT,extra".into(),
                "MATCH,REJECT".into(),
                "FINAL,DIRECT".into(),
            ],
            topology: Some(&topo),
            subscription_profile: None,
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert_eq!(
            single_match.effective_rules.last().map(String::as_str),
            Some("MATCH,REJECT")
        );
        assert_eq!(
            single_match
                .effective_rules
                .iter()
                .filter(|r| r.starts_with("MATCH,"))
                .count(),
            1
        );

        // 3. Smart Groups fallback (template = None) also honors custom `FINAL,<group>`
        //    and safely resolves unknown targets to `GROUP_NODE_SELECT`.
        let fallback_final = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "xboard",
            custom_rules: &["final, UnknownGroup".into()],
            topology: Some(&topo),
            subscription_profile: None,
            template: None,
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert_eq!(
            fallback_final.effective_rules.last().map(String::as_str),
            Some(format!("MATCH,{GROUP_NODE_SELECT}").as_str())
        );
    }

    #[test]
    fn sanitize_tls_fallback_forces_direct_race_proxies_mode_on_final_group_only() {
        let cases = [
            // Non-standard mode on `🐟 漏网之鱼` + forbidden service group
            serde_json::json!({
                "enable": false,
                "hedge-base": "500ms",
                "profiles": {
                    "🐟 漏网之鱼": { "mode": "proxies-only" },
                    "OpenAI · ChatGPT": { "mode": "direct-race-proxies" }
                }
            }),
            // Missing `mode` key on `🐟 漏网之鱼`
            serde_json::json!({
                "enable": true,
                "profiles": {
                    "🐟 漏网之鱼": {}
                }
            }),
            // Malformed non-object profile on `🐟 漏网之鱼`
            serde_json::json!({
                "enable": true,
                "profiles": {
                    "🐟 漏网之鱼": "not-an-object"
                }
            }),
        ];

        for raw in &cases {
            let clean = sanitize_tls_fallback(Some(raw));
            assert_eq!(clean["enable"], serde_json::Value::Bool(true));
            let profiles = clean["profiles"].as_object().expect("profiles object");
            assert_eq!(profiles.len(), 1, "only GROUP_FINAL profile may remain");
            assert_eq!(
                profiles[GROUP_FINAL]["mode"].as_str(),
                Some("direct-race-proxies"),
                "mode on GROUP_FINAL must always be forced to direct-race-proxies: {clean}"
            );
        }

        // End-to-end render check: malformed mode on template is forced in xboard, omitted in none.
        let topo = sample_topo();
        let mut tpl = sample_xboard_template();
        tpl.tls_fallback = Some(cases[0].clone());
        let rendered_xboard = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "xboard",
            custom_rules: &[],
            topology: Some(&topo),
            subscription_profile: None,
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert!(rendered_xboard.tls_fallback_enabled);
        assert!(!rendered_xboard.yaml.contains("proxies-only"));
        assert!(rendered_xboard.yaml.contains("\"mode\": \"direct-race-proxies\""));

        let rendered_none = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "none",
            custom_rules: &[],
            topology: Some(&topo),
            subscription_profile: None,
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert!(!rendered_none.tls_fallback_enabled);
        assert!(!rendered_none.yaml.contains("tls-fallback:"));
    }

    #[test]
    fn real_mihomo_binary_validates_rendered_none_and_xboard_configs_when_present() {
        let gz_path = std::path::Path::new(
            "/mnt/c/Users/jesus/.agent-work/runtime/vpn-cores-v1.19.32/mihomo-itachi-v1.19.32-linux-amd64.gz",
        );
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) || !gz_path.is_file() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let bin_path = tmp.path().join("mihomo");
        let home_dir = tmp.path().join("home");
        std::fs::create_dir_all(&home_dir).unwrap();

        // Decompress real binary into temp dir.
        let gz_bytes = std::fs::read(gz_path).unwrap();
        let mut dec = flate2::read::GzDecoder::new(&gz_bytes[..]);
        let mut out = std::fs::File::create(&bin_path).unwrap();
        std::io::copy(&mut dec, &mut out).unwrap();
        drop(out);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&bin_path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&bin_path, perms).unwrap();
        }

        let topo = sample_topo();
        let tpl = sample_xboard_template();

        for (label, preset, gw_mode, use_tpl) in [
            ("none-proxy", "none", "proxy", true),
            ("none-tun", "none", "tun", true),
            ("xboard-proxy", "xboard", "proxy", true),
            ("xboard-tun", "xboard", "tun", true),
            ("xboard-router-mix", "xboard", "router_mix", true),
            ("smart-builtin-50providers", "smart", "proxy", false),
        ] {
            let rendered = render_mihomo_config(&MihomoConfigInput {
                gateway_mode: gw_mode,
                route_mode: "rule",
                listen_port: 17890,
                redir_port: DEFAULT_REDIR_PORT,
                tproxy_port: DEFAULT_TPROXY_PORT,
                dns_port: 1053,
                routing_mark: (gw_mode == "router_mix").then_some(0x1ed8),
                allow_lan: false,
                ipv6_policy: "prefer_ipv4",
                cn_bypass: true,
                adblock_enabled: true,
                template_preset: preset,
                custom_rules: &[],
                topology: Some(&topo),
                subscription_profile: None,
                template: use_tpl.then_some(&tpl),
                bridge_port: 41234,
                bridge_secret: "secret-bridge",
                ctrl_port: 49090,
                ctrl_secret: "secret-ctrl",
                extra_exclude_ips: &[],
            });
            let cfg_path = tmp.path().join(format!("{label}.yaml"));
            std::fs::write(&cfg_path, &rendered.yaml).unwrap();
            let output = std::process::Command::new(&bin_path)
                .args(["-t", "-d"])
                .arg(&home_dir)
                .arg("-f")
                .arg(&cfg_path)
                .output()
                .expect("run mihomo -t");
            assert!(
                output.status.success(),
                "mihomo -t failed for {label}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            if gw_mode == "tun" {
                assert!(rendered.yaml.contains("  stack: mixed\n"));
                assert!(rendered.yaml.contains("\"::1/128\""));
            }
        }

        // Also validate `stack: system` TUN config (RouterMix compatibility stack) against real binary.
        let system_rendered = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "tun",
            route_mode: "rule",
            listen_port: 17890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "xboard",
            custom_rules: &[],
            topology: Some(&topo),
            subscription_profile: None,
            template: Some(&tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        let system_yaml = system_rendered
            .yaml
            .replacen("  stack: mixed\n", "  stack: system\n", 1);
        let system_cfg_path = tmp.path().join("xboard-tun-system.yaml");
        std::fs::write(&system_cfg_path, &system_yaml).unwrap();
        let system_output = std::process::Command::new(&bin_path)
            .args(["-t", "-d"])
            .arg(&home_dir)
            .arg("-f")
            .arg(&system_cfg_path)
            .output()
            .expect("run mihomo -t (stack: system)");
        assert!(
            system_output.status.success(),
            "mihomo -t failed for stack: system: stdout={} stderr={}",
            String::from_utf8_lossy(&system_output.stdout),
            String::from_utf8_lossy(&system_output.stderr)
        );
    }

    #[test]
    fn rendered_yaml_uses_https_cloudflare_204_with_unified_delay() {
        let topo = sample_topo();
        let rendered = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 17890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: false,
            template_preset: "xboard",
            custom_rules: &[],
            topology: Some(&topo),
            subscription_profile: None,
            template: None,
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert!(rendered.yaml.contains("unified-delay: true\n"));
        assert!(
            rendered
                .yaml
                .contains("url: \"https://cp.cloudflare.com/generate_204\""),
            "expected HTTPS Cloudflare 204 test URL in rendered YAML"
        );
        assert!(
            !rendered.yaml.contains("https://www.gstatic.com/generate_204"),
            "rendered YAML must not inflate latency with HTTPS gstatic URL"
        );
    }

    #[test]
    fn xboard_builtin_renders_exact_router_group_order_choice_rank_ruvds_germany_and_all_50_providers() {
        let mk_exit = |id: &str, name: &str, rc: &str| VpnExitNodeInfo {
            node_id: id.into(),
            name: name.into(),
            overlay_ip: "100.64.0.10".into(),
            flow_port: 18443,
            region_code: rc.into(),
            region_label: None,
            online: true,
            rtt_ms: Some(30),
            supports_ipv6: false,
            direct_endpoints: vec![],
            schedule_hint: Default::default(),
        };
        let topo = VpnTopologySnapshot {
            tenant_id: "t-router".into(),
            visible_exits: vec![
                mk_exit("e-isv", "Isvoro(HK)", ""),
                mk_exit("e-po0", "PO0(HK)", ""),
                mk_exit("e-hy-hk", "Hyonix(HK)", ""),
                mk_exit("e-dw", "DataWave(HK)", ""),
                mk_exit("e-yt", "Yuntu(HK)", ""),
                mk_exit("e-hy-tyo", "Hyonix(TYO)", ""),
                mk_exit("e-vps-tyo", "V.PS(TYO)", ""),
                mk_exit("e-tyo-home", "Tokyo(Home)", ""),
                mk_exit("e-hy-sg", "Hyonix(SG)", ""),
                mk_exit("e-leg-sg", "LegendVPS(SG)", ""),
                mk_exit("e-hy-la", "Hyonix(LA)", ""),
                mk_exit("e-hou-host", "Houston(Host)", ""),
                mk_exit("e-hou-mush", "Houston(mushroom)", ""),
                // Deliberately pass erroneous `"FR"` to prove `RuVDS(FRA)` ALWAYS maps to `🇩🇪 德国`!
                mk_exit("e-ruvds", "RuVDS(FRA)", "FR"),
                mk_exit("e-hy-syd", "Hyonix(SYD)", ""),
            ],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: AdminTransitPolicy::default(),
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x55u8; 32],
            credential_rev: 1,
            control_plane_hosts: vec!["www.itachi.fans".into()],
            transport_bypass_ips: vec!["203.0.113.99".into()],
            mesh_subnet_cidrs: vec![],
            client_region_code: Some("CN".into()),
        };

        let rendered = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: true,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "smart",
            custom_rules: &[],
            topology: Some(&topo),
            subscription_profile: None,
            template: None,
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });

        // 1. Exact 5-section group order:
        //    4 Meta + 6 Populated Countries (canonical order!) + 7 City groups (A-Z!)
        //    + 39 Business groups (exact XBoard order!) + 3 Fixed bottom groups = 59 groups.
        let mut expected_groups: Vec<String> = vec![
            GROUP_NODE_SELECT.into(),
            GROUP_AUTO_SELECT.into(),
            GROUP_FAILOVER.into(),
            GROUP_LOAD_BALANCE.into(),
            "🇭🇰 香港".into(),
            "🇯🇵 日本".into(),
            "🇸🇬 新加坡".into(),
            "🇺🇸 美国".into(),
            "🇩🇪 德国".into(),
            "🇦🇺 澳大利亚".into(),
            "📍 Frankfurt".into(),
            "📍 HongKong".into(),
            "📍 Houston".into(),
            "📍 LosAngeles".into(),
            "📍 Singapore".into(),
            "📍 Sydney".into(),
            "📍 Tokyo".into(),
        ];
        for &(biz, _) in CANONICAL_BUSINESS_GROUPS {
            expected_groups.push(biz.to_string());
        }
        expected_groups.push(GROUP_DOMESTIC.into());
        expected_groups.push(GROUP_FINAL.into());
        expected_groups.push(GROUP_ADBLOCK.into());
        assert_eq!(rendered.group_names, expected_groups);
        assert!(
            !rendered.yaml.contains("🇫🇷 法国"),
            "RuVDS(FRA) must NEVER create a France group!"
        );
        assert!(
            !rendered.yaml.contains(GROUP_GLOBAL_DIRECT),
            "legacy 🎯 全球直连 must not be emitted in XBoard proxy-groups"
        );

        // 2. Verify all 50 rule-providers and key rules + top bypasses are present
        let rp = default_xboard_rule_providers();
        assert_eq!(rp.as_object().unwrap().len(), 50);
        for &(pname, _, _, _, _, _) in DEFAULT_XBOARD_RULE_PROVIDERS {
            assert!(
                rendered.yaml.contains(&format!("  \"{pname}\":\n")),
                "missing rule-provider {pname} in rendered YAML"
            );
        }
        assert_eq!(rendered.effective_rules[0], "DOMAIN-SUFFIX,itachi.fans,DIRECT");
        assert_eq!(rendered.effective_rules[1], "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve");
        assert_eq!(rendered.effective_rules[2], "IP-CIDR6,fd72:6f6f:6d6c::/48,DIRECT,no-resolve");
        assert!(rendered.effective_rules.contains(&"IP-CIDR,203.0.113.99/32,DIRECT,no-resolve".to_string()));
        assert!(rendered.effective_rules.contains(&"RULE-SET,rs-openai,OpenAI · ChatGPT".to_string()));
        assert!(rendered.effective_rules.contains(&"RULE-SET,rs-anthropic,Anthropic · Claude".to_string()));
        assert!(rendered.effective_rules.contains(&"RULE-SET,telegramcidr,📲 Telegram,no-resolve".to_string()));
        assert!(rendered.effective_rules.contains(&"RULE-SET,rs-microsoft,Ⓜ️ Microsoft".to_string()));
        assert_eq!(rendered.effective_rules.last().map(String::as_str), Some("MATCH,🐟 漏网之鱼"));
        assert!(rendered.yaml.contains("unified-delay: true\n"));

        // 3. Verify fixed policies (`🧭 国内优先` -> `[DIRECT]`, `🛡 广告拦截` -> `[REJECT, DIRECT]`)
        let dom_section = rendered
            .yaml
            .split(&format!("  - name: \"{}\"\n", GROUP_DOMESTIC))
            .nth(1)
            .unwrap()
            .split(&format!("  - name: \"{}\"\n", GROUP_FINAL))
            .next()
            .unwrap();
        assert!(dom_section.contains("      - \"DIRECT\"\n"));
        assert!(!dom_section.contains(GROUP_NODE_SELECT));

        // 4. Verify `$choiceRank` order inside `OpenAI · ChatGPT`:
        //    DataWave(HK) (Rank 0) < 📍 Frankfurt (Rank 1) < 🇦🇺 澳大利亚 (Rank 2)
        //    < 🚀 节点选择 (Rank 3) < ♻️ 自动选择 (Rank 3) < DIRECT (Rank 4)
        let openai_section = rendered
            .yaml
            .split("  - name: \"OpenAI · ChatGPT\"\n")
            .nth(1)
            .unwrap()
            .split("  - name: \"Anthropic · Claude\"\n")
            .next()
            .unwrap();
        let pos_node = openai_section.find("\"DataWave(HK)\"").unwrap();
        let pos_city = openai_section.find("\"📍 Frankfurt\"").unwrap();
        let pos_au = openai_section.find("\"🇦🇺 澳大利亚\"").unwrap();
        let pos_de = openai_section.find("\"🇩🇪 德国\"").unwrap();
        let pos_us = openai_section.find("\"🇺🇸 美国\"").unwrap();
        let pos_jp = openai_section.find("\"🇯🇵 日本\"").unwrap();
        let pos_hk = openai_section.find("\"🇭🇰 香港\"").unwrap();
        let pos_sg = openai_section.find("\"🇸🇬 新加坡\"").unwrap();
        let pos_sel = openai_section.find(&format!("\"{GROUP_NODE_SELECT}\"")).unwrap();
        let pos_auto = openai_section.find(&format!("\"{GROUP_AUTO_SELECT}\"")).unwrap();
        let pos_direct = openai_section.find("\"DIRECT\"").unwrap();
        assert!(pos_node < pos_city);
        assert!(pos_city < pos_au);
        assert!(pos_au < pos_de && pos_de < pos_us && pos_us < pos_jp && pos_jp < pos_hk && pos_hk < pos_sg);
        assert!(pos_sg < pos_sel && pos_sel < pos_auto && pos_auto < pos_direct);

        // 5. Verify `🎬 Netflix` omits `DIRECT`
        let netflix_section = rendered
            .yaml
            .split("  - name: \"🎬 Netflix\"\n")
            .nth(1)
            .unwrap()
            .split("  - name: \"🐭 Disney+\"\n")
            .next()
            .unwrap();
        assert!(!netflix_section.contains("\"DIRECT\""));
    }

    #[test]
    fn tls_fallback_single_profile_invariant_enforced_and_rejects_stray_profiles() {
        let topo = sample_topo();
        let poisoned_tpl = VpnTemplatePayload {
            id: "xboard".into(),
            name: "Poisoned".into(),
            description: String::new(),
            sha256: "0".repeat(64),
            updated_at: None,
            groups: vec![],
            rules: vec!["MATCH,🐟 漏网之鱼".into()],
            rule_providers: None,
            tls_fallback: Some(serde_json::json!({
                "enable": true,
                "profiles": {
                    "🐟 漏网之鱼": { "mode": "direct-race-proxies" },
                    "🧭 国内优先": { "mode": "direct-race-proxies" },
                    "OpenAI · ChatGPT": { "mode": "direct-race-proxies" }
                }
            })),
        };

        // 1. Rendered smart-routing YAML MUST sanitize out every stray profile and pass preflight!
        let rendered = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "router_mix",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: Some(0x1ed8),
            allow_lan: true,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "xboard",
            custom_rules: &[],
            topology: Some(&topo),
            subscription_profile: None,
            template: Some(&poisoned_tpl),
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert!(rendered.tls_fallback_enabled);
        preflight_validate_rendered_mihomo_yaml(&rendered, true)
            .expect("sanitized smart-routing YAML must pass single-profile tls-fallback invariant");

        // 2. Single (`none`) mode MUST omit `tls-fallback` and pass with `smart_routing_enabled = false`.
        let rendered_single = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: false,
            template_preset: "none",
            custom_rules: &[],
            topology: Some(&topo),
            subscription_profile: None,
            template: None,
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        });
        assert!(!rendered_single.tls_fallback_enabled);
        preflight_validate_rendered_mihomo_yaml(&rendered_single, false)
            .expect("single-mode YAML without tls-fallback must pass");
        assert!(
            verify_tls_fallback_invariant(&rendered_single.yaml, true).is_err(),
            "smart-routing preflight must fail when tls-fallback block is absent"
        );

        // 3. Hand-tampered YAML with stray `🧭 国内优先` or `OpenAI · ChatGPT` MUST fail closed!
        let stray_yaml = r#"
tls-fallback:
  enable: true
  profiles:
    "🐟 漏网之鱼":
      mode: direct-race-proxies
    "🧭 国内优先":
      mode: direct-race-proxies
"#;
        let err = verify_tls_fallback_invariant(stray_yaml, true)
            .expect_err("stray tls-fallback profile MUST be rejected fail-closed");
        assert!(err.contains("🧭 国内优先"), "error must name stray profile: {err}");

        let wrong_mode_yaml = r#"
tls-fallback:
  enable: true
  profiles:
    "🐟 漏网之鱼":
      mode: proxy-only
"#;
        assert!(
            verify_tls_fallback_invariant(wrong_mode_yaml, true).is_err(),
            "non-direct-race-proxies mode MUST be rejected"
        );
    }

    #[test]
    fn compile_candidate_renders_all_21_native_ss2022_and_vless_reality_nodes_with_strict_tls_fallback() {
        use super::super::subscriptions::{
            NormalizedProxyNode, NormalizedProxyProtocol, ResolvedConfirmedIpGroup,
            ResolvedSubscriptionProfile,
        };

        // Construct a realistic 21-node production subscription (3 lines x 7 exits = 21 cells,
        // mixing SIP022 SS2022 and VLESS+XTLS-REALITY+Vision) with confirmed exit-IP groups.
        let exits = [
            ("Singapore", "SG", "legend-sg", "217.116.175.208"),
            ("HongKong", "HK", "hyonix-hk", "45.145.229.10"),
            ("Tokyo", "JP", "hyonix-tyo", "103.178.55.12"),
            ("LosAngeles", "US", "hyonix-la", "23.94.88.14"),
            ("Frankfurt", "DE", "ruvds-fra", "194.87.210.22"),
            ("Sydney", "AU", "hyonix-syd", "103.214.20.18"),
            ("London", "GB", "hyonix-lon", "185.199.10.30"),
        ];
        let lines = [
            ("po0-gz", "po0-gz.itachi.fans", 58120u16, true),
            ("tencent-sh", "tencent-sh.itachi.fans", 58220u16, false),
            ("iepl-sz", "iepl-sz.itachi.fans", 58320u16, true),
        ];

        let mut nodes = Vec::new();
        let mut by_ip: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
        let mut port_offset = 0u16;
        for (line_name, host, base_port, use_ss2022) in lines {
            for (city, country, exit_name, verified_ip) in exits {
                let name = format!("{city}({line_name})");
                let protocol = if use_ss2022 {
                    NormalizedProxyProtocol::Ss2022 {
                        cipher: "2022-blake3-aes-256-gcm".into(),
                        server_psk_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                        user_psk_b64: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".into(),
                    }
                } else {
                    NormalizedProxyProtocol::VlessReality {
                        uuid: "11111111-2222-3333-4444-555555555555".into(),
                        sni: "www.microsoft.com".into(),
                        public_key: "r0A2N2J8M3vL9sK4tQ5wX6yZ7aB8cD9eF0gH1iJ2kL0".into(),
                        short_id: "a1b2c3d4".into(),
                        vision: true,
                        fingerprint: "chrome".into(),
                        network: "tcp".into(),
                        ws_path: None,
                        ws_host: None,
                        grpc_service_name: None,
                    }
                };
                nodes.push(NormalizedProxyNode {
                    name: name.clone(),
                    server: host.to_string(),
                    port: base_port + port_offset,
                    city: city.to_string(),
                    country: country.to_string(),
                    region: country.to_string(),
                    line_name: line_name.to_string(),
                    exit_id: String::new(),
                    exit_name: exit_name.to_string(),
                    verified_exit_ip: Some(verified_ip.to_string()),
                    multiplier_ppm: 1_000_000,
                    protocol,
                });
                by_ip
                    .entry(verified_ip.to_string())
                    .or_insert_with(|| (city.to_string(), Vec::new()))
                    .1
                    .push(name);
                port_offset += 1;
            }
        }
        assert_eq!(nodes.len(), 21);

        let confirmed_ip_groups: Vec<ResolvedConfirmedIpGroup> = by_ip
            .into_iter()
            .map(|(ip, (city, node_names))| ResolvedConfirmedIpGroup {
                group_name: format!("📍 {city} [{ip}]"),
                verified_exit_ip: ip,
                city,
                node_names,
            })
            .collect();

        let sub = ResolvedSubscriptionProfile {
            profile_id: "auto".into(),
            subscription_id: "sub-21".into(),
            label: "MeshHarbor VPN".into(),
            revision: 12,
            allowed: true,
            deny_reason: None,
            expires_at_ms: None,
            userinfo: None,
            confirmed_ip_groups,
            nodes,
            fetched_at_ms: 1_750_000_000_000,
        };

        let rendered = compile_candidate(&MihomoConfigInput {
            gateway_mode: "tun",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "xboard",
            custom_rules: &[],
            topology: None,
            subscription_profile: Some(&sub),
            template: None,
            bridge_port: 0,
            bridge_secret: "",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        })
        .expect("21-node native subscription compile_candidate must succeed");

        assert!(!rendered.uses_legacy_bridge, "must NOT use legacy mhvf1 loopback bridge");
        assert_eq!(rendered.proxy_names.len(), 21);
        assert!(rendered.tls_fallback_enabled);
        verify_tls_fallback_invariant(&rendered.yaml, true).unwrap();

        // Direct native SS2022 + VLESS-REALITY-Vision proxies rendered (zero 127.0.0.1 socks5 bridge!)
        assert!(!rendered.yaml.contains("type: socks5"));
        assert!(rendered.yaml.contains("type: ss\n"));
        assert!(rendered.yaml.contains("cipher: \"2022-blake3-aes-256-gcm\""));
        assert!(rendered.yaml.contains(
            "password: \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\""
        ));
        assert!(rendered.yaml.contains("type: vless\n"));
        assert!(rendered.yaml.contains("flow: \"xtls-rprx-vision\""));
        assert!(rendered.yaml.contains("client-fingerprint: \"chrome\""));
        assert!(rendered.yaml.contains("reality-opts:\n"));
        assert!(rendered.yaml.contains("public-key: \"r0A2N2J8M3vL9sK4tQ5wX6yZ7aB8cD9eF0gH1iJ2kL0\""));
        assert!(rendered.yaml.contains("short-id: \"a1b2c3d4\""));

        // Confirmed exit-IP groups present (`📍 City [IP]`) and included in groups
        assert!(rendered.group_names.contains(&"📍 Singapore [217.116.175.208]".to_string()));
        assert!(rendered.group_names.contains(&"📍 Frankfurt [194.87.210.22]".to_string()));
        assert!(rendered.group_names.contains(&GROUP_NODE_SELECT.to_string()));
        assert!(rendered.group_names.contains(&GROUP_AUTO_SELECT.to_string()));
        assert!(rendered.group_names.contains(&GROUP_FINAL.to_string()));

        // Strictly ONE profile under tls-fallback (`🐟 漏网之鱼`)
        let tf_section = rendered
            .yaml
            .split("tls-fallback:\n")
            .nth(1)
            .unwrap()
            .split("rule-providers:\n")
            .next()
            .unwrap();
        assert!(tf_section.contains(GROUP_FINAL));
        assert!(tf_section.contains("direct-race-proxies"));
        assert!(!tf_section.contains("OpenAI · ChatGPT"));
        assert!(!tf_section.contains(GROUP_DOMESTIC));
    }

    #[test]
    fn compiles_all_advanced_settings_and_profile_overrides_while_preserving_tls_fallback_invariant() {
        let topo = sample_topo();
        let tuning = AdvancedVpnSettings {
            system_proxy_bypass: vec!["*.corp.internal".into()],
            tun_stack: "gvisor".into(),
            tun_strict_route: false,
            tun_mtu: 1420,
            dns_enhanced_mode: "redir-host".into(),
            unified_delay: false,
            tcp_concurrent: false,
            log_level: "debug".into(),
            keep_core_running: true,
            ..Default::default()
        };
        let ov_yaml = r#"
tls-fallback:
  enable: true
  profiles:
    "OpenAI · ChatGPT":
      mode: direct-race-proxies
prepend-proxies:
  - name: "Override-JP"
    type: ss
    server: 198.51.100.77
    port: 8388
    cipher: aes-256-gcm
    password: override-pass
prepend-proxy-groups:
  - name: "Override-Corp"
    type: select
    proxies:
      - "Override-JP"
      - "DIRECT"
prepend-rules:
  - "DOMAIN-SUFFIX,corp.example.com,Override-Corp"
append-rules:
  - "DOMAIN,extra-tail.example.com,DIRECT"
"#;
        let parsed_ov = super::super::profile_overrides::parse_profile_override_yaml(ov_yaml).unwrap();
        assert!(parsed_ov.warnings.iter().any(|w| w.contains("OpenAI · ChatGPT")));

        let rendered = compile_candidate_with_options(
            &MihomoConfigInput {
                gateway_mode: "tun",
                route_mode: "rule",
                listen_port: 7890,
                redir_port: DEFAULT_REDIR_PORT,
                tproxy_port: DEFAULT_TPROXY_PORT,
                dns_port: 1053,
                routing_mark: None,
                allow_lan: false,
                ipv6_policy: "prefer_ipv4",
                cn_bypass: true,
                adblock_enabled: false,
                template_preset: "xboard",
                custom_rules: &[],
                topology: Some(&topo),
                subscription_profile: None,
                template: None,
                bridge_port: 41234,
                bridge_secret: "secret-bridge",
                ctrl_port: 49090,
                ctrl_secret: "secret-ctrl",
                extra_exclude_ips: &[],
            },
            Some(&tuning),
            None,
            Some(&parsed_ov),
        )
        .expect("compile_candidate_with_options must succeed");

        assert!(rendered.yaml.contains("unified-delay: false\n"));
        assert!(rendered.yaml.contains("tcp-concurrent: false\n"));
        assert!(rendered.yaml.contains("log-level: debug\n"));
        assert!(rendered.yaml.contains("stack: gvisor\n"));
        assert!(rendered.yaml.contains("strict-route: false\n"));
        assert!(rendered.yaml.contains("mtu: 1420\n"));
        assert!(rendered.yaml.contains("enhanced-mode: redir-host\n"));
        assert!(rendered.yaml.contains("store-fake-ip: false\n"));
        assert!(!rendered.yaml.contains("fake-ip-range:"));
        assert!(rendered.proxy_names.contains(&"Override-JP".to_string()));
        assert!(rendered.group_names.contains(&"Override-Corp".to_string()));
        assert!(rendered
            .effective_rules
            .iter()
            .any(|r| r == "DOMAIN-SUFFIX,corp.example.com,Override-Corp"));
        assert!(rendered
            .effective_rules
            .iter()
            .any(|r| r == "DOMAIN,extra-tail.example.com,DIRECT"));
        assert_eq!(
            rendered.effective_rules.last().map(String::as_str),
            Some("MATCH,🐟 漏网之鱼")
        );
        verify_tls_fallback_invariant(&rendered.yaml, true).unwrap();
    }

    #[test]
    fn dns_fallback_selector_priorities_and_custom_dns_settings() {
        let topo = sample_topo();
        let base_input = |topology| MihomoConfigInput {
            gateway_mode: "proxy",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "xboard",
            custom_rules: &[],
            topology,
            subscription_profile: None,
            template: None,
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        };

        // Priority 1: `♻️ 自动选择` has only real proxy leaves -> fallback routes through `♻️ 自动选择`.
        let p1 = compile_candidate_with_options(&base_input(Some(&topo)), None, None, None).unwrap();
        assert!(p1.yaml.contains(&format!("\"https://1.1.1.1/dns-query#{GROUP_AUTO_SELECT}\"")));
        assert!(p1.yaml.contains(&format!("\"https://8.8.8.8/dns-query#{GROUP_AUTO_SELECT}\"")));
        assert!(p1.yaml.contains("proxy-server-nameserver:\n    - \"https://doh.pub/dns-query\"\n"));

        // Priority 2: override pollutes `♻️ 自动选择` with `DIRECT` -> falls back to `🚀 节点选择`.
        let pollute_auto = super::super::profile_overrides::parse_profile_override_yaml(
            "proxy-groups:\n  - name: \"♻️ 自动选择\"\n    type: url-test\n    proxies:\n      - \"HK-BGP-01\"\n      - \"DIRECT\"\n",
        )
        .unwrap();
        let p2 = compile_candidate_with_options(
            &base_input(Some(&topo)),
            None,
            None,
            Some(&pollute_auto),
        )
        .unwrap();
        assert!(p2.yaml.contains(&format!("\"https://1.1.1.1/dns-query#{GROUP_NODE_SELECT}\"")));
        assert!(!p2.yaml.contains(&format!("#{GROUP_AUTO_SELECT}")));

        // Priority 3: zero proxies -> bare fallback URLs (no `#` fragment).
        let p3 = compile_candidate_with_options(&base_input(None), None, None, None).unwrap();
        assert!(p3.yaml.contains("    - \"https://1.1.1.1/dns-query\"\n"));
        assert!(!p3.yaml.contains(&format!("#{GROUP_AUTO_SELECT}")));
        assert!(!p3.yaml.contains(&format!("#{GROUP_NODE_SELECT}")));

        // Custom DNS: custom nameservers, custom fallback (preserving explicit `#` & appending auto to bare),
        // and custom fake-ip-filter retaining mandatory entries!
        let custom_dns = AdvancedVpnSettings {
            dns_nameservers: Some(vec!["https://223.5.5.5/dns-query".into()]),
            dns_fallback: Some(vec![
                "https://9.9.9.9/dns-query".into(),
                "https://1.0.0.1/dns-query#DIRECT".into(),
            ]),
            dns_fake_ip_filter: Some(vec!["+.corp.example".into()]),
            ..Default::default()
        };
        let rendered_custom = compile_candidate_with_options(
            &base_input(Some(&topo)),
            Some(&custom_dns),
            None,
            None,
        )
        .unwrap();
        assert!(rendered_custom.yaml.contains("nameserver:\n    - \"https://223.5.5.5/dns-query\"\n"));
        assert!(rendered_custom.yaml.contains(&format!("\"https://9.9.9.9/dns-query#{GROUP_AUTO_SELECT}\"")));
        assert!(rendered_custom.yaml.contains("\"https://1.0.0.1/dns-query#DIRECT\""));
        assert!(rendered_custom.yaml.contains("\"+.corp.example\""));
        assert!(rendered_custom.yaml.contains("\"+.itachi.fans\""));
        assert!(rendered_custom.yaml.contains("\"*.mh.internal\""));
        assert!(rendered_custom.yaml.contains("proxy-server-nameserver:\n    - \"https://doh.pub/dns-query\"\n"));

        // `dns_fallback: Some(vec![])` explicitly disables BOTH `fallback:` and `fallback-filter:`.
        let disable_fb = AdvancedVpnSettings {
            dns_fallback: Some(Vec::new()),
            dns_fake_ip_filter: Some(Vec::new()),
            ..Default::default()
        };
        let rendered_no_fb = compile_candidate_with_options(
            &base_input(Some(&topo)),
            Some(&disable_fb),
            None,
            None,
        )
        .unwrap();
        assert!(!rendered_no_fb.yaml.contains("  fallback:\n"));
        assert!(!rendered_no_fb.yaml.contains("  fallback-filter:\n"));
        assert!(!rendered_no_fb.yaml.contains("\"+.corp.example\""));
        assert!(rendered_no_fb.yaml.contains("\"+.itachi.fans\""));

        // `dns_fallback: None` inherits default proxy-routed fallback (`#♻️ 自动选择`) & `fallback-filter:`.
        let inherited = AdvancedVpnSettings {
            dns_nameservers: None,
            dns_fallback: None,
            dns_fake_ip_filter: None,
            ..Default::default()
        };
        let rendered_inherited = compile_candidate_with_options(
            &base_input(Some(&topo)),
            Some(&inherited),
            None,
            None,
        )
        .unwrap();
        assert!(rendered_inherited.yaml.contains("nameserver:\n    - \"https://doh.pub/dns-query\"\n"));
        assert!(rendered_inherited.yaml.contains(&format!("\"https://1.1.1.1/dns-query#{GROUP_AUTO_SELECT}\"")));
        assert!(rendered_inherited.yaml.contains("  fallback-filter:\n"));
    }

    #[test]
    fn default_selected_respects_cn_bypass_adblock_template_target_and_shared_auth() {
        let topo = sample_topo();
        let tpl = sample_xboard_template();
        let rendered = compile_candidate_with_options(
            &MihomoConfigInput {
                gateway_mode: "proxy",
                route_mode: "rule",
                listen_port: 7890,
                redir_port: DEFAULT_REDIR_PORT,
                tproxy_port: DEFAULT_TPROXY_PORT,
                dns_port: 1053,
                routing_mark: None,
                allow_lan: false,
                ipv6_policy: "prefer_ipv4",
                cn_bypass: false,
                adblock_enabled: false,
                template_preset: "xboard",
                custom_rules: &[],
                topology: Some(&topo),
                subscription_profile: None,
                template: Some(&tpl),
                bridge_port: 41234,
                bridge_secret: "secret-bridge",
                ctrl_port: 49090,
                ctrl_secret: "secret-ctrl",
                extra_exclude_ips: &[],
            },
            None,
            None,
            None,
        )
        .unwrap();

        let by_name: HashMap<&str, &RenderedGroupSummary> = rendered
            .rendered_groups
            .iter()
            .map(|g| (g.name.as_str(), g))
            .collect();
        assert_eq!(
            by_name[GROUP_NODE_SELECT].default_selected.as_deref(),
            Some(GROUP_AUTO_SELECT)
        );
        assert_eq!(by_name[GROUP_AUTO_SELECT].default_selected, None);
        assert_eq!(by_name[GROUP_FAILOVER].default_selected, None);
        assert_eq!(by_name[GROUP_LOAD_BALANCE].default_selected, None);
        assert_eq!(
            by_name["OpenAI · ChatGPT"].default_selected.as_deref(),
            Some("🇺🇸 美国")
        );
        assert_eq!(by_name[GROUP_SHARED_AUTH].default_selected, None);
        assert_eq!(
            by_name[GROUP_DOMESTIC].default_selected.as_deref(),
            Some(GROUP_NODE_SELECT)
        );
        assert_eq!(
            by_name[GROUP_ADBLOCK].default_selected.as_deref(),
            Some("DIRECT")
        );

        let localapi = rendered.to_localapi_groups_json(&BTreeMap::new());
        let groups_arr = localapi["groups"].as_array().unwrap();
        let dom = groups_arr.iter().find(|g| g["name"] == GROUP_DOMESTIC).unwrap();
        let ad = groups_arr.iter().find(|g| g["name"] == GROUP_ADBLOCK).unwrap();
        let oai = groups_arr.iter().find(|g| g["name"] == "OpenAI · ChatGPT").unwrap();
        assert_eq!(dom["selected"], GROUP_NODE_SELECT);
        assert_eq!(ad["selected"], "DIRECT");
        assert_eq!(oai["selected"], "🇺🇸 美国");
    }

    #[test]
    fn composes_global_override_before_per_profile_override_deterministically() {
        let topo = sample_topo();
        let global_ov = super::super::profile_overrides::parse_profile_override_yaml(
            r#"
prepend-proxies:
  - name: "Global-Node"
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-256-gcm
    password: global-password
prepend-proxy-groups:
  - name: "Shared-Group"
    type: select
    proxies:
      - "Global-Node"
      - "DIRECT"
prepend-rules:
  - "DOMAIN,conflict.example.com,Global-Node"
  - "DOMAIN,global-only.example.com,Global-Node"
append-rules:
  - "DOMAIN,tail-global.example.com,DIRECT"
"#,
        )
        .unwrap();
        let profile_ov = super::super::profile_overrides::parse_profile_override_yaml(
            r#"
prepend-proxies:
  - name: "Profile-Node"
    type: ss
    server: 198.51.100.11
    port: 8388
    cipher: aes-256-gcm
    password: profile-password
append-proxy-groups:
  - name: "Shared-Group"
    type: select
    proxies:
      - "Profile-Node"
      - "Global-Node"
prepend-rules:
  - "DOMAIN,conflict.example.com,Profile-Node"
append-rules:
  - "DOMAIN,tail-profile.example.com,Profile-Node"
"#,
        )
        .unwrap();

        let rendered = compile_candidate_with_options(
            &MihomoConfigInput {
                gateway_mode: "proxy",
                route_mode: "rule",
                listen_port: 7890,
                redir_port: DEFAULT_REDIR_PORT,
                tproxy_port: DEFAULT_TPROXY_PORT,
                dns_port: 1053,
                routing_mark: None,
                allow_lan: false,
                ipv6_policy: "prefer_ipv4",
                cn_bypass: true,
                adblock_enabled: true,
                template_preset: "xboard",
                custom_rules: &[],
                topology: Some(&topo),
                subscription_profile: None,
                template: None,
                bridge_port: 41234,
                bridge_secret: "secret-bridge",
                ctrl_port: 49090,
                ctrl_secret: "secret-ctrl",
                extra_exclude_ips: &[],
            },
            None,
            Some(&global_ov),
            Some(&profile_ov),
        )
        .unwrap();

        // Both global & per-profile proxies exist, with safety bypasses for both!
        assert!(rendered.proxy_names.contains(&"Global-Node".to_string()));
        assert!(rendered.proxy_names.contains(&"Profile-Node".to_string()));
        assert!(rendered.effective_rules.contains(&"IP-CIDR,198.51.100.10/32,DIRECT,no-resolve".to_string()));
        assert!(rendered.effective_rules.contains(&"IP-CIDR,198.51.100.11/32,DIRECT,no-resolve".to_string()));

        // Per-profile group definition wins over global group with same name.
        let shared = rendered
            .rendered_groups
            .iter()
            .find(|g| g.name == "Shared-Group")
            .unwrap();
        assert_eq!(shared.proxies, vec!["Profile-Node", "Global-Node"]);

        // Per-profile prepend-rule precedes global prepend-rule (first-match wins!).
        let idx_prof = rendered
            .effective_rules
            .iter()
            .position(|r| r == "DOMAIN,conflict.example.com,Profile-Node")
            .unwrap();
        let idx_glob = rendered
            .effective_rules
            .iter()
            .position(|r| r == "DOMAIN,conflict.example.com,Global-Node")
            .unwrap();
        assert!(idx_prof < idx_glob);
        assert!(rendered.effective_rules.contains(&"DOMAIN,global-only.example.com,Global-Node".to_string()));
        assert!(rendered.effective_rules.contains(&"DOMAIN,tail-global.example.com,DIRECT".to_string()));
        assert!(rendered.effective_rules.contains(&"DOMAIN,tail-profile.example.com,Profile-Node".to_string()));
        verify_tls_fallback_invariant(&rendered.yaml, true).unwrap();
    }

    #[test]
    fn admin_template_match_direct_is_preserved_without_user_override() {
        let tpl = VpnTemplatePayload {
            id: "direct-tail".into(),
            name: "Direct Tail".into(),
            description: "Ends with MATCH,DIRECT".into(),
            sha256: "abc".into(),
            updated_at: None,
            groups: vec![],
            rules: vec![
                "DOMAIN-SUFFIX,openai.com,🚀 节点选择".into(),
                "MATCH,DIRECT".into(),
            ],
            rule_providers: Some(serde_json::json!({})),
            tls_fallback: None,
        };
        let rendered = compile_candidate_with_options(
            &MihomoConfigInput {
                gateway_mode: "proxy",
                route_mode: "rule",
                listen_port: 7890,
                redir_port: DEFAULT_REDIR_PORT,
                tproxy_port: DEFAULT_TPROXY_PORT,
                dns_port: 5353,
                routing_mark: None,
                allow_lan: false,
                ipv6_policy: "prefer_ipv4",
                cn_bypass: true,
                adblock_enabled: false,
                template_preset: "direct-tail",
                custom_rules: &[],
                topology: None,
                subscription_profile: None,
                template: Some(&tpl),
                bridge_port: 49080,
                bridge_secret: "bridge-sec",
                ctrl_port: 49090,
                ctrl_secret: "ctrl-sec",
                extra_exclude_ips: &[],
            },
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            rendered.effective_rules.last().map(String::as_str),
            Some("MATCH,DIRECT"),
            "Admin template MATCH,DIRECT must not be overwritten by default final group"
        );
    }

    #[test]
    fn emits_router_ram_keepalive_tun_udp_timeout_and_game_boost_mtu_and_sniffer_skip() {
        let topo = sample_topo();
        let mk_input = |gw_mode: &'static str| MihomoConfigInput {
            gateway_mode: gw_mode,
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: (gw_mode == "router_mix").then_some(0x1ed8),
            allow_lan: gw_mode == "router_mix",
            ipv6_policy: "prefer_ipv4",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "xboard",
            custom_rules: &[],
            topology: Some(&topo),
            subscription_profile: None,
            template: None,
            bridge_port: 41234,
            bridge_secret: "secret-bridge",
            ctrl_port: 49090,
            ctrl_secret: "secret-ctrl",
            extra_exclude_ips: &[],
        };

        // 1. Router profile (`router_mix`) emits `memconservative`, keep-alive tuning, no TUN.
        let router_cfg = compile_candidate_with_game_boost(
            &mk_input("router_mix"),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(router_cfg.yaml.contains("keep-alive-idle: 30\n"));
        assert!(router_cfg.yaml.contains("keep-alive-interval: 15\n"));
        assert!(router_cfg.yaml.contains("geodata-loader: memconservative\n"));
        assert_eq!(geodata_loader_for_profile(true), "memconservative");
        assert_eq!(geodata_loader_for_profile(false), "standard");

        // 2. Desktop TUN without Game Boost emits `standard` (on non-router builds), `udp-timeout: 300`, default MTU 1500, no sniffer skip.
        let desktop_tun = compile_candidate_with_game_boost(
            &mk_input("tun"),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(desktop_tun.yaml.contains("keep-alive-idle: 30\n"));
        assert!(desktop_tun.yaml.contains("keep-alive-interval: 15\n"));
        assert!(desktop_tun.yaml.contains("  mtu: 1500\n"));
        assert!(desktop_tun.yaml.contains("  udp-timeout: 300\n"));
        assert!(!desktop_tun.yaml.contains("skip-dst-address:"));
        if !cfg!(feature = "router") && !super::super::openwrt_mix::is_openwrt_host() {
            assert!(desktop_tun.yaml.contains("geodata-loader: standard\n"));
        }

        // 3. Explicit Game Boost enabled -> `tun.mtu: 1360`, `tun.udp-timeout: 300`, AND `sniffer.skip-dst-address`!
        let gb_cfg = meshharbor_node_core::vpn_policy::GameBoostConfig {
            enabled: true,
            active_preset_id: "cs2".into(),
            region: "jp".into(),
            custom_cidrs: vec!["45.121.184.0/24".into(), "162.254.192.0/21".into()],
            ..Default::default()
        }
        .normalize();
        let gb_tuning = GameBoostMihomoTuning::from_config(&gb_cfg);
        let gaming_tun = compile_candidate_with_game_boost(
            &mk_input("tun"),
            None,
            None,
            None,
            Some(&gb_tuning),
        )
        .unwrap();
        assert!(gaming_tun.yaml.contains("  mtu: 1360\n"));
        assert!(gaming_tun.yaml.contains("  udp-timeout: 300\n"));
        assert!(gaming_tun.yaml.contains("sniffer:\n  enable: true\n"));
        assert!(gaming_tun.yaml.contains("  skip-dst-address:\n"));
        assert!(gaming_tun.yaml.contains("    - \"45.121.184.0/24\"\n"));
        assert!(gaming_tun.yaml.contains("    - \"162.254.192.0/21\"\n"));
        verify_tls_fallback_invariant(&gaming_tun.yaml, true).unwrap();

        // 4. Implicit Game Boost detection through `__global__` override also activates `mtu: 1360` + `skip-dst-address`!
        let gb_ov_yaml = super::super::game_boost::merge_game_boost_into_override_yaml(None, &gb_cfg);
        let parsed_gb_ov =
            super::super::profile_overrides::parse_profile_override_yaml(&gb_ov_yaml).unwrap();
        let gaming_inferred = compile_candidate_with_options(
            &mk_input("tun"),
            None,
            Some(&parsed_gb_ov),
            None,
        )
        .unwrap();
        assert!(gaming_inferred.yaml.contains("  mtu: 1360\n"));
        assert!(gaming_inferred.yaml.contains("    - \"45.121.184.0/24\"\n"));
        assert!(gaming_inferred.yaml.contains("    - \"162.254.192.0/21\"\n"));
        verify_tls_fallback_invariant(&gaming_inferred.yaml, true).unwrap();

        // 5. Custom-CIDR-only Game Boost (NO built-in preset process!) MUST still activate
        //    `tun.mtu: 1360` AND `sniffer.skip-dst-address`!
        let cidr_only_gb = meshharbor_node_core::vpn_policy::GameBoostConfig {
            enabled: true,
            active_preset_id: "custom".into(),
            region: "jp".into(),
            custom_processes: vec![],
            custom_cidrs: vec!["198.51.100.0/24".into()],
            ..Default::default()
        }
        .normalize();
        let cidr_only_ov_yaml =
            super::super::game_boost::merge_game_boost_into_override_yaml(None, &cidr_only_gb);
        let parsed_cidr_only =
            super::super::profile_overrides::parse_profile_override_yaml(&cidr_only_ov_yaml)
                .unwrap();
        let cidr_only_rendered = compile_candidate_with_options(
            &mk_input("tun"),
            None,
            Some(&parsed_cidr_only),
            None,
        )
        .unwrap();
        assert!(cidr_only_rendered.yaml.contains("  mtu: 1360\n"));
        assert!(cidr_only_rendered.yaml.contains("sniffer:\n  enable: true\n"));
        assert!(cidr_only_rendered.yaml.contains("    - \"198.51.100.0/24\"\n"));
        verify_tls_fallback_invariant(&cidr_only_rendered.yaml, true).unwrap();

        // 6. Custom-process-only Game Boost (NO built-in preset process, NO CIDRs!) MUST still
        //    activate BOTH `tun.mtu: 1360` AND `sniffer.skip-dst-address` (P1-R6-08)!
        let proc_only_gb = meshharbor_node_core::vpn_policy::GameBoostConfig {
            enabled: true,
            active_preset_id: "custom".into(),
            region: "hk".into(),
            custom_processes: vec!["MyIndieArena.exe".into()],
            custom_cidrs: vec![],
            ..Default::default()
        }
        .normalize();
        let proc_only_ov_yaml =
            super::super::game_boost::merge_game_boost_into_override_yaml(None, &proc_only_gb);
        let parsed_proc_only =
            super::super::profile_overrides::parse_profile_override_yaml(&proc_only_ov_yaml)
                .unwrap();
        let proc_only_rendered = compile_candidate_with_options(
            &mk_input("tun"),
            None,
            Some(&parsed_proc_only),
            None,
        )
        .unwrap();
        assert!(proc_only_rendered.yaml.contains("  mtu: 1360\n"));
        assert!(proc_only_rendered.yaml.contains("sniffer:\n  enable: true\n"));
        assert!(proc_only_rendered.yaml.contains("  skip-dst-address:\n"));
        assert!(proc_only_rendered.yaml.contains("    - \"192.168.0.0/16\"\n"));

        // 7. Ordinary App Split Tunneling rules (`DIRECT` / `PROXY` / `REJECT`), INCLUDING built-in
        //    game preset process names and ordinary IP-CIDRs, MUST NOT falsely trigger Game Boost!
        let app_rules_only = super::super::profile_overrides::parse_profile_override_yaml(
            "prepend-rules:\n  - \"PROCESS-NAME,WeChat.exe,DIRECT\"\n  - \"PROCESS-NAME,curl,PROXY\"\n  - \"PROCESS-NAME,cs2.exe,DIRECT\"\n  - \"PROCESS-NAME,valorant.exe,PROXY\"\n  - \"PROCESS-NAME,steam.exe,REJECT\"\n  - \"IP-CIDR,45.121.184.0/24,DIRECT,no-resolve\"\n",
        )
        .unwrap();
        let non_game = compile_candidate_with_options(
            &mk_input("tun"),
            None,
            Some(&app_rules_only),
            None,
        )
        .unwrap();
        assert!(non_game.yaml.contains("  mtu: 1500\n"));
        assert!(!non_game.yaml.contains("skip-dst-address:"));

        // 8. Disabled GameBoostConfig with saved custom_cidrs MUST NOT trigger Game Boost!
        let disabled_gb = meshharbor_node_core::vpn_policy::GameBoostConfig {
            enabled: false,
            active_preset_id: "custom".into(),
            custom_cidrs: vec!["198.51.100.0/24".into()],
            ..Default::default()
        }
        .normalize();
        let disabled_tuning = GameBoostMihomoTuning::from_config(&disabled_gb);
        let disabled_rendered = compile_candidate_with_game_boost(
            &mk_input("tun"),
            None,
            None,
            None,
            Some(&disabled_tuning),
        )
        .unwrap();
        assert!(disabled_rendered.yaml.contains("  mtu: 1500\n"));
        assert!(!disabled_rendered.yaml.contains("skip-dst-address:"));

        // 9. Explicit process-only GameBoostMihomoTuning (`enabled: true, cidrs: []`) AND inferred
        //    game-group rule (`🎮 游戏加速`) MUST emit BOTH `tun.mtu: 1360` AND `skip-dst-address`!
        let explicit_proc_only = GameBoostMihomoTuning {
            enabled: true,
            cidrs: Vec::new(),
            ..Default::default()
        };
        let explicit_proc_rendered = compile_candidate_with_game_boost(
            &mk_input("tun"),
            None,
            None,
            None,
            Some(&explicit_proc_only),
        )
        .unwrap();
        assert!(explicit_proc_rendered.yaml.contains("  mtu: 1360\n"));
        assert!(explicit_proc_rendered.yaml.contains("  skip-dst-address:\n"));
        assert!(explicit_proc_rendered.yaml.contains("    - \"10.0.0.0/8\"\n"));
        assert!(explicit_proc_rendered.yaml.contains("    - \"100.64.0.0/10\"\n"));

        let game_group_ov = super::super::profile_overrides::parse_profile_override_yaml(
            "prepend-rules:\n  - \"PROCESS-NAME,cs2.exe,🎮 游戏加速\"\n",
        )
        .unwrap();
        let game_group_rendered = compile_candidate_with_options(
            &mk_input("tun"),
            None,
            Some(&game_group_ov),
            None,
        )
        .unwrap();
        assert!(game_group_rendered.yaml.contains("  mtu: 1360\n"));
        assert!(game_group_rendered.yaml.contains("  skip-dst-address:\n"));
    }

    #[test]
    fn coexistence_hidden_outbound_and_udp_tcp_split_rules_and_game_only_mode() {
        let sub = ResolvedSubscriptionProfile {
            profile_id: "sub-game".into(),
            subscription_id: "sub-game".into(),
            label: "Sub Game".into(),
            revision: 1,
            allowed: true,
            deny_reason: None,
            expires_at_ms: None,
            nodes: vec![
                NormalizedProxyNode {
                    name: "JP-Tokyo-01".into(),
                    country: "JP".into(),
                    region: "JP".into(),
                    city: "Tokyo".into(),
                    line_name: String::new(),
                    exit_id: String::new(),
                    exit_name: "JP-Tokyo-01".into(),
                    verified_exit_ip: None,
                    multiplier_ppm: 1_000_000,
                    server: "198.51.100.10".into(),
                    port: 443,
                    protocol: NormalizedProxyProtocol::Shadowsocks {
                        cipher: "aes-256-gcm".into(),
                        password: "pw".into(),
                        udp: true,
                        plugin: None,
                        plugin_opts: BTreeMap::new(),
                    },
                },
                // Hostile subscription node attempting to hijack `__mh_game_accel__`!
                NormalizedProxyNode {
                    name: HIDDEN_GAME_ACCEL_OUTBOUND.into(),
                    country: "HK".into(),
                    region: "HK".into(),
                    city: "HongKong".into(),
                    line_name: String::new(),
                    exit_id: String::new(),
                    exit_name: "HK-01".into(),
                    verified_exit_ip: None,
                    multiplier_ppm: 1_000_000,
                    server: "198.51.100.20".into(),
                    port: 8388,
                    protocol: NormalizedProxyProtocol::Shadowsocks {
                        cipher: "aes-256-gcm".into(),
                        password: "pw2".into(),
                        udp: true,
                        plugin: None,
                        plugin_opts: BTreeMap::new(),
                    },
                },
            ],
            confirmed_ip_groups: Vec::new(),
            userinfo: None,
            fetched_at_ms: 0,
        };
        let mk_input = |route_mode: &'static str| MihomoConfigInput {
            gateway_mode: "tun",
            route_mode,
            listen_port: 17890,
            redir_port: 7892,
            tproxy_port: 7893,
            dns_port: 17853,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "dual_stack",
            cn_bypass: true,
            adblock_enabled: true,
            template_preset: "xboard",
            custom_rules: &[],
            topology: None,
            subscription_profile: Some(&sub),
            template: None,
            bridge_port: 0,
            bridge_secret: "",
            ctrl_port: 19090,
            ctrl_secret: "secret",
            extra_exclude_ips: &[],
        };

        let gb_cfg = meshharbor_node_core::vpn_policy::GameBoostConfig {
            enabled: true,
            active_preset_id: "cs2".into(),
            region: "jp".into(),
            custom_cidrs: vec!["45.121.184.0/24".into(), "2001:db8:42::/48".into()],
            ..Default::default()
        }
        .normalize();
        let adapter = GameBoostLoopbackAdapter {
            socks5_port: 41234,
            username: "mhg-user1234".into(),
            password: "super-secret-password".into(),
            adapter_gen: 7,
        };
        // Debug redacts ephemeral credentials!
        let dbg_str = format!("{adapter:?}");
        assert!(!dbg_str.contains("mhg-user1234"));
        assert!(!dbg_str.contains("super-secret-password"));
        assert!(dbg_str.contains("[REDACTED]"));

        // 1. Coexistence mode with live adapter + conflicting App Rule + profile prepend rule
        let app_ov = super::super::profile_overrides::parse_profile_override_yaml(
            "prepend-rules:\n  - \"PROCESS-NAME,cs2.exe,DIRECT\"\n",
        )
        .unwrap();
        let prof_ov = super::super::profile_overrides::parse_profile_override_yaml(
            "prepend-rules:\n  - \"PROCESS-NAME,cs2.exe,REJECT\"\n",
        )
        .unwrap();
        let live_tuning = GameBoostMihomoTuning::from_runtime(
            &gb_cfg,
            Some("JP-Tokyo-01".into()),
            true,
            Some(adapter.clone()),
            false,
        );
        let rendered = compile_candidate_with_game_boost(
            &mk_input("rule"),
            None,
            Some(&app_ov),
            Some(&prof_ov),
            Some(&live_tuning),
        )
        .unwrap();
        assert!(rendered.hidden_game_accel_emitted);
        assert!(!rendered.game_only_mode);
        assert!(rendered.yaml.contains("  - name: \"__mh_game_accel__\"\n    type: socks5\n    server: \"127.0.0.1\"\n    port: 41234\n"));
        // Hidden outbound NEVER appears in user-facing proxy lists or proxy-groups!
        assert!(!rendered.proxy_names.iter().any(|p| is_hidden_internal_outbound(p)));
        assert!(!rendered.rendered_outbounds.iter().any(|o| is_hidden_internal_outbound(&o.name)));
        assert!(!rendered.rendered_groups.iter().any(|g| {
            is_hidden_internal_outbound(&g.name)
                || g.proxies.iter().any(|m| is_hidden_internal_outbound(m))
        }));
        // Hostile subscription node named `__mh_game_accel__` was safely renamed!
        assert!(rendered.proxy_names.iter().any(|p| p == "198.51.100.20:8388"));

        // Verify strict rule order: Bulk CDN DIRECT < UDP AND < TCP pinned Exit < profile/App Rules!
        let pos_cdn = rendered
            .effective_rules
            .iter()
            .position(|r| r == "DOMAIN-SUFFIX,steamcontent.com,DIRECT")
            .expect("Bulk CDN rule");
        let pos_udp_proc = rendered
            .effective_rules
            .iter()
            .position(|r| r == "AND,((PROCESS-NAME,cs2.exe),(NETWORK,UDP)),__mh_game_accel__")
            .expect("Game UDP proc AND rule");
        let pos_udp_v4 = rendered
            .effective_rules
            .iter()
            .position(|r| r == "AND,((IP-CIDR,45.121.184.0/24,no-resolve),(NETWORK,UDP)),__mh_game_accel__")
            .expect("Game UDP CIDR4 AND rule");
        let pos_udp_v6 = rendered
            .effective_rules
            .iter()
            .position(|r| r == "AND,((IP-CIDR6,2001:db8:42::/48,no-resolve),(NETWORK,UDP)),__mh_game_accel__")
            .expect("Game UDP CIDR6 AND rule");
        let pos_tcp_proc = rendered
            .effective_rules
            .iter()
            .position(|r| r == "PROCESS-NAME,cs2.exe,JP-Tokyo-01")
            .expect("Game TCP proc rule on pinned Exit");
        let pos_prof_rule = rendered
            .effective_rules
            .iter()
            .position(|r| r == "PROCESS-NAME,cs2.exe,REJECT")
            .expect("Profile prepend rule");
        let pos_app_rule = rendered
            .effective_rules
            .iter()
            .position(|r| r == "PROCESS-NAME,cs2.exe,DIRECT")
            .expect("App rule");
        assert!(pos_cdn < pos_udp_proc);
        assert!(pos_udp_proc < pos_udp_v4 && pos_udp_v4 < pos_udp_v6);
        assert!(pos_udp_v6 < pos_tcp_proc);
        assert!(pos_tcp_proc < pos_prof_rule && pos_prof_rule < pos_app_rule);

        // 2. Fallback when loopback adapter is None: NO `__mh_game_accel__` proxy or rule emitted!
        let no_adapter_tuning = GameBoostMihomoTuning::from_runtime(
            &gb_cfg,
            Some("JP-Tokyo-01".into()),
            true,
            None,
            false,
        );
        let fallback_rendered = compile_candidate_with_game_boost(
            &mk_input("rule"),
            None,
            None,
            None,
            Some(&no_adapter_tuning),
        )
        .unwrap();
        assert!(!fallback_rendered.hidden_game_accel_emitted);
        assert!(!fallback_rendered.yaml.contains(HIDDEN_GAME_ACCEL_OUTBOUND));
        assert!(fallback_rendered
            .effective_rules
            .iter()
            .any(|r| r == "PROCESS-NAME,cs2.exe,JP-Tokyo-01"));

        // 3. Missing strict pinned Exit MUST fail closed in preflight (never substitute daily selector!)
        let missing_exit_tuning = GameBoostMihomoTuning::from_runtime(
            &gb_cfg,
            Some("nonexistent-exit-node".into()),
            true,
            Some(adapter.clone()),
            false,
        );
        let err = compile_candidate_with_game_boost(
            &mk_input("rule"),
            None,
            None,
            None,
            Some(&missing_exit_tuning),
        )
        .unwrap_err();
        assert!(err.contains("nonexistent-exit-node"), "unexpected error: {err}");

        // 4. Daily `direct` and `global` modes stay in `mode: rule` while boosting!
        let daily_direct = compile_candidate_with_game_boost(
            &mk_input("direct"),
            None,
            None,
            None,
            Some(&live_tuning),
        )
        .unwrap();
        assert!(daily_direct.yaml.contains("mode: rule\n"));
        assert_eq!(daily_direct.effective_rules.last().map(String::as_str), Some("MATCH,DIRECT"));
        assert!(daily_direct
            .effective_rules
            .iter()
            .any(|r| r == "AND,((PROCESS-NAME,cs2.exe),(NETWORK,UDP)),__mh_game_accel__"));

        let daily_global = compile_candidate_with_game_boost(
            &mk_input("global"),
            None,
            None,
            None,
            Some(&live_tuning),
        )
        .unwrap();
        assert!(daily_global.yaml.contains("mode: rule\n"));
        assert_eq!(
            daily_global.effective_rules.last().map(String::as_str),
            Some(&*format!("MATCH,{GROUP_NODE_SELECT}"))
        );

        // 5. Minimal standalone `GameOnly` TUN mode (Daily OFF + Boost ON)
        let game_only_tuning = GameBoostMihomoTuning::from_runtime(
            &gb_cfg,
            Some("JP-Tokyo-01".into()),
            true,
            Some(adapter.clone()),
            true,
        );
        let go_rendered = compile_candidate_with_game_boost(
            &mk_input("rule"),
            None,
            Some(&app_ov),
            Some(&prof_ov),
            Some(&game_only_tuning),
        )
        .unwrap();
        assert!(go_rendered.game_only_mode);
        assert!(go_rendered.hidden_game_accel_emitted);
        assert!(!go_rendered.tls_fallback_enabled);
        assert!(go_rendered.group_names.is_empty());
        assert_eq!(go_rendered.proxy_names, vec!["JP-Tokyo-01".to_string()]);
        assert!(go_rendered.yaml.contains("mixed-port: 0\n"));
        assert!(go_rendered.yaml.contains("  strict-route: false\n"));
        assert!(!go_rendered.yaml.contains("inet4-address:"));
        let go_tun = yaml_top_section(&go_rendered.yaml, "tun");
        let go_excludes = yaml_nested_list(&go_tun, "route-exclude-address");
        assert!(go_excludes.iter().any(|x| x == "198.18.0.0/15"));
        assert!(go_excludes.iter().any(|x| x == "fc00::/16"));
        let go_hijack = yaml_nested_list(&go_tun, "dns-hijack");
        assert!(go_hijack.iter().any(|x| x == "any:53"));
        assert!(go_hijack.iter().any(|x| x == "tcp://any:53"));
        let go_dns = yaml_top_section(&go_rendered.yaml, "dns");
        assert_eq!(yaml_scalar_in_section(&go_dns, "enable").as_deref(), Some("true"));
        assert_eq!(yaml_scalar_in_section(&go_dns, "enhanced-mode").as_deref(), Some("redir-host"));
        assert_eq!(yaml_scalar_in_section(&go_dns, "fake-ip-range").as_deref(), Some("192.0.2.1/30"));
        assert_eq!(
            yaml_nested_list(&go_dns, "nameserver"),
            vec!["system".to_string()]
        );
        assert_eq!(
            yaml_nested_list(&go_dns, "proxy-server-nameserver"),
            vec![
                "https://223.5.5.5/dns-query".to_string(),
                "https://1.12.12.12/dns-query".to_string(),
            ]
        );
        assert!(go_dns.contains("  nameserver-policy:\n"));
        assert!(go_dns.contains("\"+.steampowered.com\":\n"));
        assert!(go_dns.contains("\"+.steamserver.net\":\n"));
        assert!(!go_dns.contains("  fallback:\n"));
        assert!(go_rendered.effective_rules.iter().any(|r| r == "PROCESS-NAME,meshharbord.exe,DIRECT"));
        assert!(go_rendered.effective_rules.iter().any(|r| r == "PROCESS-NAME,meshharbord,DIRECT"));
        assert!(go_rendered.yaml.contains("  mtu: 1360\n"));
        assert!(go_rendered.yaml.contains("proxy-groups: []\n"));
        assert!(!go_rendered.yaml.contains("tls-fallback:"));
        assert!(!go_rendered.yaml.contains("rule-providers:"));
        assert_eq!(go_rendered.effective_rules.last().map(String::as_str), Some("MATCH,DIRECT"));
        // Daily App Rules & Profile overrides are NOT emitted in GameOnly!
        assert!(!go_rendered.effective_rules.iter().any(|r| r == "PROCESS-NAME,cs2.exe,REJECT"));
        assert!(go_rendered
            .effective_rules
            .iter()
            .any(|r| r == "AND,((PROCESS-NAME,cs2.exe),(NETWORK,UDP)),__mh_game_accel__"));
        assert!(go_rendered
            .effective_rules
            .iter()
            .any(|r| r == "PROCESS-NAME,cs2.exe,JP-Tokyo-01"));

        // 5b. Daily VPN System/Local Proxy (`proxy`, NOT full-machine TUN) + Game Boost ON:
        //     keeps `mixed-port` serving daily proxy rules with `redir-host` DNS while adding a
        //     surgical zero-DNS-hijack Game-Capture TUN (`192.0.2.1/30`, excludes `198.18.0.0/15`
        //     and `fc00::/16`) and isolating all non-game TUN traffic via `IN-TYPE,TUN,DIRECT`
        //     BEFORE daily rules!
        let mut sys_proxy_input = mk_input("rule");
        sys_proxy_input.gateway_mode = "proxy";
        let sys_proxy_gb = GameBoostMihomoTuning::from_runtime(
            &gb_cfg,
            Some("JP-Tokyo-01".into()),
            true,
            Some(adapter.clone()),
            false,
        );
        let sp_rendered = compile_candidate_with_game_boost(
            &sys_proxy_input,
            None,
            Some(&app_ov),
            Some(&prof_ov),
            Some(&sys_proxy_gb),
        )
        .unwrap();
        assert!(!sp_rendered.game_only_mode);
        assert!(sp_rendered.hidden_game_accel_emitted);
        assert!(sp_rendered.yaml.contains("mixed-port: 17890\n"));
        assert!(sp_rendered.yaml.contains("  strict-route: false\n"));
        assert!(!sp_rendered.yaml.contains("inet4-address:"));
        let sp_tun = yaml_top_section(&sp_rendered.yaml, "tun");
        let sp_excludes = yaml_nested_list(&sp_tun, "route-exclude-address");
        assert!(sp_excludes.iter().any(|x| x == "198.18.0.0/15"));
        assert!(sp_excludes.iter().any(|x| x == "fc00::/16"));
        let sp_dns = yaml_top_section(&sp_rendered.yaml, "dns");
        assert_eq!(yaml_scalar_in_section(&sp_dns, "enhanced-mode").as_deref(), Some("redir-host"));
        assert_eq!(yaml_scalar_in_section(&sp_dns, "fake-ip-range").as_deref(), Some("192.0.2.1/30"));
        assert!(!sp_rendered.yaml.contains("dns-hijack:"));
        let game_udp_pos = sp_rendered
            .effective_rules
            .iter()
            .position(|r| r == "AND,((PROCESS-NAME,cs2.exe),(NETWORK,UDP)),__mh_game_accel__")
            .expect("game UDP rule present");
        let tun_direct_pos = sp_rendered
            .effective_rules
            .iter()
            .position(|r| r == "IN-TYPE,TUN,DIRECT")
            .expect("IN-TYPE,TUN,DIRECT isolation rule present");
        let daily_reject_pos = sp_rendered
            .effective_rules
            .iter()
            .position(|r| r == "PROCESS-NAME,cs2.exe,REJECT")
            .expect("daily rule present for proxy-port traffic");
        assert!(game_udp_pos < tun_direct_pos);
        assert!(tun_direct_pos < daily_reject_pos);

        // 6. Empty game selections in GameOnly MUST NOT capture all UDP!
        let empty_gb = meshharbor_node_core::vpn_policy::GameBoostConfig {
            enabled: true,
            active_preset_id: "custom".into(),
            custom_processes: vec![],
            custom_cidrs: vec![],
            ..Default::default()
        }
        .normalize();
        let empty_go = GameBoostMihomoTuning::from_runtime(
            &empty_gb,
            None,
            false,
            Some(adapter),
            true,
        );
        let empty_rendered = compile_candidate_with_game_boost(
            &mk_input("rule"),
            None,
            None,
            None,
            Some(&empty_go),
        )
        .unwrap();
        assert!(!empty_rendered.hidden_game_accel_emitted);
        assert!(!empty_rendered.yaml.contains(HIDDEN_GAME_ACCEL_OUTBOUND));
        assert_eq!(empty_rendered.effective_rules.last().map(String::as_str), Some("MATCH,DIRECT"));

        // 7. Preflight rejects dangling `__mh_game_accel__` rule if hidden proxy is missing!
        let mut tampered = rendered.clone();
        tampered.hidden_game_accel_emitted = false;
        assert!(preflight_validate_rendered_mihomo_yaml(&tampered, true).is_err());
    }

    #[test]
    fn game_only_dns_preserves_shellcrash_non_game_and_uses_doh_for_all_presets_and_proxy_hosts() {
        let mut topo = sample_topo();
        topo.control_plane_hosts = vec!["www.itachi.fans".into(), "203.0.113.5".into()];
        topo.granted_entries[0].endpoints = vec![VpnProtocolEndpoint {
            protocol: "mhgame1".into(),
            host: "entry-hk.itachi.fans".into(),
            port: 43650,
            sni: None,
            public_key: None,
            short_id: None,
            server_ipsk_b64: None,
            obfs: None,
            obfs_password: None,
            alpn: Vec::new(),
            skip_cert_verify: false,
            supports_ipv6: false,
            supports_udp: true,
        }];
        topo.visible_exits[0].direct_endpoints = vec![VpnProtocolEndpoint {
            protocol: "ss2022".into(),
            host: "gen2.itachi.fans".into(),
            port: 18388,
            sni: None,
            public_key: None,
            short_id: None,
            server_ipsk_b64: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
            obfs: None,
            obfs_password: None,
            alpn: Vec::new(),
            skip_cert_verify: false,
            supports_ipv6: false,
            supports_udp: true,
        }];

        let adapter = GameBoostLoopbackAdapter {
            socks5_port: 44123,
            username: "mhgb".into(),
            password: "secret-password".into(),
            adapter_gen: 7,
        };
        let mk_input = || MihomoConfigInput {
            gateway_mode: "tun",
            route_mode: "rule",
            listen_port: 0,
            redir_port: 0,
            tproxy_port: 0,
            dns_port: 0,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "disable",
            cn_bypass: false,
            adblock_enabled: false,
            template_preset: "none",
            custom_rules: &[],
            topology: Some(&topo),
            subscription_profile: None,
            template: None,
            bridge_port: 19001,
            bridge_secret: "bridge-sec",
            ctrl_port: 19002,
            ctrl_secret: "ctrl-sec",
            extra_exclude_ips: &[],
        };

        // Verify Dota 2 preset + proxy server hostname (`gen2.itachi.fans`) + control-plane/entry hosts.
        let dota_cfg = meshharbor_node_core::vpn_policy::GameBoostConfig {
            enabled: true,
            standalone_without_vpn: true,
            active_preset_id: "dota2".into(),
            ..Default::default()
        }
        .normalize();
        let dota_tuning = GameBoostMihomoTuning::from_runtime(
            &dota_cfg,
            Some("HK-BGP-01".into()),
            true,
            Some(adapter.clone()),
            true,
        );
        let rendered = compile_candidate_with_game_boost(
            &mk_input(),
            None,
            None,
            None,
            Some(&dota_tuning),
        )
        .expect("GameOnly Dota 2 config must compile and pass preflight");

        let dns_sec = yaml_top_section(&rendered.yaml, "dns");
        let ntp_sec = yaml_top_section(&rendered.yaml, "ntp");
        assert_eq!(yaml_scalar_in_section(&ntp_sec, "enable").as_deref(), Some("true"));
        assert_eq!(
            yaml_scalar_in_section(&ntp_sec, "write-to-system").as_deref(),
            Some("false")
        );
        assert_eq!(
            yaml_scalar_in_section(&ntp_sec, "server").as_deref(),
            Some("ntp.aliyun.com")
        );
        assert_eq!(yaml_scalar_in_section(&ntp_sec, "port").as_deref(), Some("123"));
        assert_eq!(yaml_scalar_in_section(&ntp_sec, "interval").as_deref(), Some("30"));

        // Verify normal Daily VPN config also renders non-intrusive in-process NTP for SS2022.
        let daily_rendered = compile_candidate_with_options(&mk_input(), None, None, None)
            .expect("Daily VPN config must compile");
        let daily_ntp = yaml_top_section(&daily_rendered.yaml, "ntp");
        assert_eq!(yaml_scalar_in_section(&daily_ntp, "enable").as_deref(), Some("true"));
        assert_eq!(
            yaml_scalar_in_section(&daily_ntp, "write-to-system").as_deref(),
            Some("false")
        );
        assert_eq!(
            yaml_scalar_in_section(&daily_ntp, "server").as_deref(),
            Some("ntp.aliyun.com")
        );
        assert_eq!(yaml_scalar_in_section(&dns_sec, "enable").as_deref(), Some("true"));
        assert_eq!(
            yaml_scalar_in_section(&dns_sec, "enhanced-mode").as_deref(),
            Some("redir-host")
        );
        assert_eq!(
            yaml_scalar_in_section(&dns_sec, "fake-ip-range").as_deref(),
            Some("192.0.2.1/30")
        );
        // Default `"system"` nameserver preserves host OS / corporate split-DNS / LAN / ShellCrash
        // transparent UDP/53 resolution for non-game traffic (`P1-07`).
        assert_eq!(
            yaml_nested_list(&dns_sec, "default-nameserver"),
            vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()]
        );
        assert_eq!(
            yaml_nested_list(&dns_sec, "nameserver"),
            vec!["system".to_string()]
        );
        assert_eq!(
            yaml_nested_list(&dns_sec, "proxy-server-nameserver"),
            vec![
                "https://223.5.5.5/dns-query".to_string(),
                "https://1.12.12.12/dns-query".to_string(),
            ]
        );
        assert!(!dns_sec.contains("  fallback:\n"));
        assert!(!dns_sec.contains("fallback-filter:"));

        // Verify custom `AdvancedVpnSettings.dns_nameservers` + `global_override` private `hosts:`
        // & corporate split-DNS `nameserver-policy` are preserved alongside game DoH policies (`P1-07`)!
        let custom_adv = AdvancedVpnSettings {
            dns_nameservers: Some(vec!["10.10.0.53".to_string(), "system".to_string()]),
            ..Default::default()
        };
        let corp_ov = super::super::profile_overrides::parse_profile_override_yaml(
            r#"
hosts:
  gitlab.corp.internal: 10.10.1.5
dns:
  nameserver-policy:
    "+.corp.internal": "10.10.0.53"
"#,
        )
        .unwrap();
        let corp_rendered = compile_candidate_with_game_boost(
            &mk_input(),
            Some(&custom_adv),
            Some(&corp_ov),
            None,
            Some(&dota_tuning),
        )
        .expect("GameOnly with corporate split-DNS must compile");
        let corp_hosts = yaml_top_section(&corp_rendered.yaml, "hosts");
        assert!(corp_hosts.contains("\"gitlab.corp.internal\": \"10.10.1.5\""));
        let corp_dns = yaml_top_section(&corp_rendered.yaml, "dns");
        assert_eq!(yaml_scalar_in_section(&corp_dns, "use-hosts").as_deref(), Some("true"));
        assert_eq!(
            yaml_nested_list(&corp_dns, "nameserver"),
            vec!["10.10.0.53".to_string(), "system".to_string()]
        );
        assert!(
            corp_dns.contains("    \"+.corp.internal\": \"10.10.0.53\""),
            "GameOnly must preserve corporate split-DNS nameserver-policy in:\n{corp_dns}"
        );
        assert!(
            corp_dns.contains("    \"+.dota2.com\":\n      - \"https://223.5.5.5/dns-query\""),
            "GameOnly must still route game domains over DoH alongside corporate split-DNS"
        );

        // R4 P2-01: Explicit `dns.use-hosts: false` MUST be respected even when `hosts:` is non-empty!
        let corp_ov_hosts_disabled = super::super::profile_overrides::parse_profile_override_yaml(
            r#"
hosts:
  gitlab.corp.internal: 10.10.1.5
dns:
  use-hosts: false
"#,
        )
        .unwrap();
        let corp_disabled_rendered = compile_candidate_with_game_boost(
            &mk_input(),
            Some(&custom_adv),
            Some(&corp_ov_hosts_disabled),
            None,
            Some(&dota_tuning),
        )
        .expect("GameOnly with explicit use-hosts: false must compile");
        let corp_disabled_dns = yaml_top_section(&corp_disabled_rendered.yaml, "dns");
        assert_eq!(
            yaml_scalar_in_section(&corp_disabled_dns, "use-hosts").as_deref(),
            Some("false"),
            "explicit persisted dns.use-hosts: false must NOT be overridden by non-empty hosts:"
        );

        for expected_key in [
            "+.dota2.com",
            "+.steampowered.com",
            "+.steamserver.net",
            "+.steamcommunity.com",
            "+.valvesoftware.com",
            "+.steamstatic.com",
            "+.steamcontent.com",
            "gen2.itachi.fans",
            "ntp.aliyun.com",
            "www.itachi.fans",
            "entry-hk.itachi.fans",
        ] {
            let needle = format!("    \"{expected_key}\":\n      - \"https://223.5.5.5/dns-query\"\n      - \"https://1.12.12.12/dns-query\"");
            assert!(
                dns_sec.contains(&needle),
                "expected DoH nameserver-policy entry for `{expected_key}` in:\n{dns_sec}"
            );
        }
        // Non-game domains must NEVER be forced onto DoH policy (preserving router ShellCrash).
        assert!(!dns_sec.contains("openai.com"));
        assert!(!dns_sec.contains("google.com"));
        assert!(!dns_sec.contains("github.com"));
        // Literal IP control-plane hosts must NOT be put into nameserver-policy.
        assert!(!dns_sec.contains("203.0.113.5"));

        // Verify ALL 22 built-in game presets emit every bypass_domain into DoH nameserver-policy.
        for preset in meshharbor_node_core::vpn_policy::builtin_game_boost_presets() {
            let cfg = meshharbor_node_core::vpn_policy::GameBoostConfig {
                enabled: true,
                standalone_without_vpn: true,
                active_preset_id: preset.id.clone(),
                ..Default::default()
            }
            .normalize();
            let tuning = GameBoostMihomoTuning::from_runtime(
                &cfg,
                Some("HK-BGP-01".into()),
                true,
                Some(adapter.clone()),
                true,
            );
            let out = compile_candidate_with_game_boost(
                &mk_input(),
                None,
                None,
                None,
                Some(&tuning),
            )
            .unwrap_or_else(|e| panic!("GameOnly compile failed for preset `{}`: {e}", preset.id));
            let sec = yaml_top_section(&out.yaml, "dns");
            for dom in &preset.bypass_domains {
                let pat = format!("    \"+.{dom}\":\n      - \"https://223.5.5.5/dns-query\"\n");
                assert!(
                    sec.contains(&pat),
                    "preset `{}` missing DoH policy for `+.{dom}`",
                    preset.id
                );
            }
        }
    }

    #[test]
    fn router_mix_without_tproxy_emits_utun_system_and_ipv6_fake_ip_and_compound_and_hosts_dns() {
        let topo = sample_topo();
        let ov = super::super::profile_overrides::parse_profile_override_yaml(
            r#"
hosts:
  nas.lan: 192.168.31.10
  router.lan: [192.168.31.1, fd00::1]
dns:
  listen: 0.0.0.0:9999
  use-hosts: true
  respect-rules: true
  fake-ip-filter:
    - "+.corp.internal"
  nameserver-policy:
    "+.corp.internal": 10.0.0.53
prepend-rules:
  - "AND,((NETWORK,UDP),(SRC-PORT,43648-44415)),DIRECT"
  - "OR,((IN-TYPE,TPROXY),(UID,1000)),DIRECT"
"#,
        )
        .expect("parse override");

        let rendered = compile_candidate_with_options(
            &MihomoConfigInput {
                gateway_mode: "router_mix",
                route_mode: "rule",
                listen_port: 7890,
                redir_port: DEFAULT_REDIR_PORT,
                tproxy_port: 0, // kernel lacks xt_TPROXY -> utun + MARK mode!
                dns_port: 1053,
                routing_mark: Some(0x1ed8),
                allow_lan: true,
                ipv6_policy: "dual_stack",
                cn_bypass: true,
                adblock_enabled: true,
                template_preset: "xboard",
                custom_rules: &["AND,((NETWORK,UDP),(SRC-PORT,43648-44415)),DIRECT".to_string()],
                topology: Some(&topo),
                subscription_profile: None,
                template: None,
                bridge_port: 41234,
                bridge_secret: "secret-bridge",
                ctrl_port: 49090,
                ctrl_secret: "secret-ctrl",
                extra_exclude_ips: &[],
            },
            None,
            Some(&ov),
            None,
        )
        .expect("compile_candidate_with_options must succeed and satisfy tls-fallback invariant");

        // 1. router_mix without xt_TPROXY omits tproxy-port and emits utun + system + auto-route: false
        assert!(rendered.yaml.contains("redir-port: 7892\n"));
        assert!(!rendered.yaml.contains("tproxy-port:"));
        assert!(rendered.yaml.contains("routing-mark: 7896\n"));
        assert!(rendered.yaml.contains(
            "tun:\n  enable: true\n  stack: system\n  device: utun\n  auto-route: false\n  auto-detect-interface: false\n"
        ));
        // 2. IPv6 fake-ip-range6 + daemon-owned dns.listen preserved (not overridden by 9999!)
        assert!(rendered.yaml.contains("  listen: \":1053\"\n"));
        assert!(!rendered.yaml.contains("9999"));
        assert!(rendered.yaml.contains("  fake-ip-range6: fc00::/16\n"));
        // 3. hosts + dns overrides + expanded NTP/STUN/console fake-ip-filter emitted
        assert!(rendered.yaml.contains("hosts:\n"));
        assert!(rendered.yaml.contains("  \"nas.lan\": \"192.168.31.10\"\n"));
        assert!(rendered.yaml.contains("  use-hosts: true\n"));
        assert!(rendered.yaml.contains("  respect-rules: true\n"));
        assert!(rendered.yaml.contains("  nameserver-policy:\n"));
        assert!(rendered.yaml.contains("    \"+.corp.internal\": \"10.0.0.53\"\n"));
        assert!(rendered.yaml.contains("    - \"+.corp.internal\"\n"));
        assert!(rendered.yaml.contains("    - \"time.*.com\"\n"));
        assert!(rendered.yaml.contains("    - \"*.ntp.org\"\n"));
        assert!(rendered.yaml.contains("    - \"stun.*\"\n"));
        assert!(rendered.yaml.contains("    - \"turn.rtcp.on.epicgames.com\"\n"));
        assert!(rendered.yaml.contains("    - \"steamconnecttest.com\"\n"));
        // 4. Compound AND/OR rules survive verbatim with validated target
        assert!(
            rendered
                .effective_rules
                .iter()
                .any(|r| r == "AND,((NETWORK,UDP),(SRC-PORT,43648-44415)),DIRECT"),
            "compound rule missing from effective_rules"
        );
        assert!(
            rendered
                .effective_rules
                .iter()
                .any(|r| r == "OR,((IN-TYPE,TPROXY),(UID,1000)),DIRECT")
        );
        // 5. tls-fallback single-profile invariant intact
        verify_tls_fallback_invariant(&rendered.yaml, true).unwrap();
    }

    #[test]
    fn resolve_pinned_exit_matches_real_entry_city_cells_with_entry_affinity_and_fail_closed() {
        use meshharbor_vpn_core::topology::{
            VpnEntryNodeInfo, VpnExitNodeInfo, VpnTopologySnapshot,
        };
        use super::super::subscriptions::{
            NormalizedProxyNode, NormalizedProxyProtocol, ResolvedSubscriptionProfile,
        };

        let mk_entry = |id: &str, name: &str| VpnEntryNodeInfo {
            node_id: id.into(),
            name: name.into(),
            overlay_ip: "100.65.72.1".into(),
            flow_port: 43650,
            region_code: "CN".into(),
            online: true,
            rtt_ms: Some(15),
            endpoints: Vec::new(),
            schedule_hint: Default::default(),
        };
        let mk_exit = |id: &str, name: &str, rc: &str| VpnExitNodeInfo {
            node_id: id.into(),
            name: name.into(),
            overlay_ip: "100.65.72.2".into(),
            flow_port: 43650,
            region_code: rc.into(),
            region_label: None,
            online: true,
            rtt_ms: Some(45),
            supports_ipv6: false,
            direct_endpoints: Vec::new(),
            schedule_hint: Default::default(),
        };

        let topo = VpnTopologySnapshot {
            granted_entries: vec![
                mk_entry("entry-po0-gz", "po0-gz"),
                mk_entry("entry-sh-jp-iplc", "sh-jp-iplc"),
            ],
            visible_exits: vec![
                mk_exit("6b043fe8c3ea01e9bd9a04db", "tokyo-home", "JP"),
                mk_exit("6b2b12c5b58ad12770b93dfb", "houston-meteor", ""),
                mk_exit("6af76c4852bb8c8c18ba4452", "hyonix-la", "US"),
                mk_exit("6af75e7b52bb8c8c18ba3477", "legend-sg", "SG"),
            ],
            ..Default::default()
        };

        let mk_node = |name: &str, city: &str, country: &str, line: &str, exit: &str| {
            NormalizedProxyNode {
                name: name.into(),
                server: "1.2.3.4".into(),
                port: 443,
                city: city.into(),
                country: country.into(),
                region: "APAC".into(),
                line_name: line.into(),
                exit_id: String::new(),
                exit_name: exit.into(),
                verified_exit_ip: None,
                multiplier_ppm: 1_000_000,
                protocol: NormalizedProxyProtocol::Ss2022 {
                    cipher: "2022-blake3-aes-128-gcm".into(),
                    server_psk_b64: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
                    user_psk_b64: "BBBBBBBBBBBBBBBBBBBBBB==".into(),
                },
            }
        };

        let sub = ResolvedSubscriptionProfile {
            profile_id: "default".into(),
            subscription_id: "sub-1".into(),
            label: "MeshHarbor VPN".into(),
            revision: 1,
            allowed: true,
            deny_reason: None,
            expires_at_ms: None,
            userinfo: None,
            confirmed_ip_groups: Vec::new(),
            nodes: vec![
                mk_node("Tokyo(po0-gz)", "Tokyo", "JP", "po0-gz", "Tokyo(Home)"),
                mk_node("Tokyo(sh-jp-iplc)", "Tokyo", "JP", "sh-jp-iplc", "Tokyo(Home)"),
                mk_node("Houston(po0-gz)", "Houston", "US", "po0-gz", "Houston(Host)"),
                mk_node("Los Angeles(po0-gz)", "Los Angeles", "US", "po0-gz", "Hyonix(LA)"),
                mk_node("Singapore(po0-gz)", "Singapore", "SG", "po0-gz", "LegendVPS(SG)"),
            ],
            fetched_at_ms: 1_750_000_000_000,
        };

        // 1. Pinned `tokyo-home` with Entry=`sh-jp-iplc` picks `Tokyo(sh-jp-iplc)`!
        let mut gb = meshharbor_node_core::vpn_policy::GameBoostConfig::default();
        gb.enabled = true;
        gb.primary_entry_id = Some("entry-sh-jp-iplc".into());
        gb.exit_node_id = Some("6b043fe8c3ea01e9bd9a04db".into());
        assert_eq!(
            resolve_pinned_exit_outbound_name(Some(&topo), Some(&sub), &gb, None, true),
            (Some("Tokyo(sh-jp-iplc)".into()), true)
        );

        // 2. Pinned `houston-meteor` (empty region_code, city token match) picks `Houston(po0-gz)`!
        gb.primary_entry_id = Some("entry-po0-gz".into());
        gb.exit_node_id = Some("6b2b12c5b58ad12770b93dfb".into());
        assert_eq!(
            resolve_pinned_exit_outbound_name(Some(&topo), Some(&sub), &gb, None, true),
            (Some("Houston(po0-gz)".into()), true)
        );

        // 3. Pinned `hyonix-la` & `legend-sg` resolve accurately!
        gb.exit_node_id = Some("6af76c4852bb8c8c18ba4452".into());
        assert_eq!(
            resolve_pinned_exit_outbound_name(Some(&topo), Some(&sub), &gb, None, true),
            (Some("Los Angeles(po0-gz)".into()), true)
        );
        gb.exit_node_id = Some("6af75e7b52bb8c8c18ba3477".into());
        assert_eq!(
            resolve_pinned_exit_outbound_name(Some(&topo), Some(&sub), &gb, None, true),
            (Some("Singapore(po0-gz)".into()), true)
        );

        // 4. Unknown / ungranted exit_node_id STILL fails closed (`strict_pinned = true` with raw ID)!
        gb.exit_node_id = Some("000000000000000000000000".into());
        assert_eq!(
            resolve_pinned_exit_outbound_name(Some(&topo), Some(&sub), &gb, None, true),
            (Some("000000000000000000000000".into()), true)
        );
    }

    fn yaml_top_section(yaml: &str, key: &str) -> String {
        let header = format!("{key}:");
        let mut inside = false;
        let mut out = Vec::new();
        for line in yaml.lines() {
            if !inside {
                if line.trim_end() == header {
                    inside = true;
                }
                continue;
            }
            if !line.is_empty() && !line.starts_with(' ') && !line.starts_with('#') {
                break;
            }
            out.push(line);
        }
        out.join("\n")
    }

    fn yaml_scalar_in_section(section: &str, key: &str) -> Option<String> {
        let prefix = format!("  {key}:");
        for line in section.lines() {
            if let Some(rest) = line.strip_prefix(&prefix) {
                return Some(rest.trim().trim_matches('"').trim_matches('\'').to_string());
            }
        }
        None
    }

    fn yaml_nested_list(section: &str, key: &str) -> Vec<String> {
        let header = format!("  {key}:");
        let mut inside = false;
        let mut items = Vec::new();
        for line in section.lines() {
            if !inside {
                if line.trim_end() == header {
                    inside = true;
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("    - ") {
                items.push(rest.trim().trim_matches('"').trim_matches('\'').to_string());
            } else if !line.starts_with("    ") && !line.trim().is_empty() {
                break;
            }
        }
        items
    }

    #[test]
    fn tun_excludes_ordinary_overlay_peers_and_preserves_daily_ipv6_fake_ip() {
        let extra = vec![
            "100.65.72.0/22".to_string(),
            "100.65.72.13".to_string(),
            "203.0.113.77".to_string(),
            "100.64.0.0/10".to_string(),
        ];
        // 1. Daily dual-stack Fake-IP TUN: excludes ordinary overlay peer & assigned /22,
        //    never emits blanket 100.64.0.0/10, and preserves fc00::/16 Fake-IPv6!
        let daily = render_mihomo_config(&MihomoConfigInput {
            gateway_mode: "tun",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy: "dual_stack",
            cn_bypass: true,
            adblock_enabled: false,
            template_preset: "none",
            custom_rules: &[],
            topology: None,
            subscription_profile: None,
            template: None,
            bridge_port: 41234,
            bridge_secret: "s",
            ctrl_port: 49090,
            ctrl_secret: "c",
            extra_exclude_ips: &extra,
        });
        let tun_sec = yaml_top_section(&daily.yaml, "tun");
        let excludes = yaml_nested_list(&tun_sec, "route-exclude-address");
        assert!(excludes.iter().any(|x| x == "100.65.72.0/22"));
        assert!(excludes.iter().any(|x| x == "100.65.72.13/32"));
        assert!(excludes.iter().any(|x| x == "203.0.113.77/32"));
        assert!(!excludes.iter().any(|x| x == "100.64.0.0/10"));
        assert!(!excludes.iter().any(|x| x == "fc00::/7"), "daily Fake-IPv6 MUST NOT exclude fc00::/7");
        assert!(!excludes.iter().any(|x| x == "fc00::/16"), "daily Fake-IPv6 MUST NOT exclude fc00::/16");
        assert!(excludes.iter().any(|x| x == "fd00::/8"), "daily Fake-IPv6 MUST still exclude fd00::/8 ULA");
        assert!(excludes.iter().any(|x| x == "fd72:6f6f:6d6c::/48"));
        let dns_sec = yaml_top_section(&daily.yaml, "dns");
        assert_eq!(yaml_scalar_in_section(&dns_sec, "fake-ip-range6").as_deref(), Some("fc00::/16"));
        assert!(daily.effective_rules.iter().any(|r| r == "PROCESS-NAME,meshharbord.exe,DIRECT"));
        assert!(daily.effective_rules.iter().any(|r| r == "PROCESS-NAME,meshharbord,DIRECT"));
    }

    #[test]
    fn auto_protocol_candidates_preserve_post_override_renames_and_exclude_override_proxies() {
        let sub = ResolvedSubscriptionProfile {
            profile_id: crate::vpn::subscriptions::AUTO_PROFILE_ID.into(),
            subscription_id: "sub-auto".into(),
            label: "MeshHarbor VPN".into(),
            revision: 1,
            allowed: true,
            deny_reason: None,
            expires_at_ms: None,
            userinfo: None,
            confirmed_ip_groups: vec![],
            nodes: vec![NormalizedProxyNode {
                name: "Houston(po0-gz)".into(),
                server: "po0-gz.example.com".into(),
                port: 58120,
                city: "Houston".into(),
                country: "US".into(),
                region: "US".into(),
                line_name: "po0-gz".into(),
                exit_id: "exit-houston-1".into(),
                exit_name: "houston-meteor".into(),
                verified_exit_ip: Some("23.133.1.1".into()),
                multiplier_ppm: 1_000_000,
                protocol: NormalizedProxyProtocol::Ss2022 {
                    cipher: "2022-blake3-aes-256-gcm".into(),
                    server_psk_b64: "srv".into(),
                    user_psk_b64: "usr".into(),
                },
            }],
            fetched_at_ms: 0,
        };
        let mut ov = ParsedProfileOverride::default();
        ov.prepend_proxies.push(NormalizedProxyNode {
            name: "Houston(po0-gz)".into(),
            server: "override.example.com".into(),
            port: 443,
            city: String::new(),
            country: String::new(),
            region: String::new(),
            line_name: String::new(),
            exit_id: String::new(),
            exit_name: String::new(),
            verified_exit_ip: None,
            multiplier_ppm: 1_000_000,
            protocol: NormalizedProxyProtocol::Shadowsocks {
                cipher: "aes-256-gcm".into(),
                password: "pw".into(),
                udp: true,
                plugin: None,
                plugin_opts: BTreeMap::new(),
            },
        });
        let rendered = render_mihomo_config_with_game_boost(
            &MihomoConfigInput {
                gateway_mode: "proxy",
                route_mode: "rule",
                listen_port: 7890,
                redir_port: DEFAULT_REDIR_PORT,
                tproxy_port: DEFAULT_TPROXY_PORT,
                dns_port: 1053,
                routing_mark: None,
                allow_lan: false,
                ipv6_policy: "prefer_ipv4",
                cn_bypass: true,
                adblock_enabled: false,
                template_preset: "none",
                custom_rules: &[],
                topology: None,
                subscription_profile: Some(&sub),
                template: None,
                bridge_port: 41234,
                bridge_secret: "s",
                ctrl_port: 49090,
                ctrl_secret: "c",
                extra_exclude_ips: &[],
            },
            None,
            None,
            Some(&ov),
            None,
        );
        // Override keeps "Houston(po0-gz)"; genuine auto node is renamed to "Houston(po0-gz) #2".
        assert!(rendered.proxy_names.iter().any(|n| n == "Houston(po0-gz)"));
        assert!(rendered.proxy_names.iter().any(|n| n == "Houston(po0-gz) #2"));
        assert_eq!(rendered.auto_protocol_candidates.len(), 1);
        assert_eq!(rendered.auto_protocol_candidates[0].name, "Houston(po0-gz) #2");
        assert_eq!(rendered.auto_protocol_candidates[0].exit_id, "exit-houston-1");
    }

    #[test]
    fn r7_p1_10_p1_11_game_only_separates_dns_ipv6_and_sanitizes_absent_proxy_dns_upstreams() {
        let gb = GameBoostMihomoTuning {
            enabled: true,
            game_only_mode: true,
            processes: vec!["dota2.exe".into()],
            cidrs: Vec::new(),
            game_domains: vec!["dota2.com".into()],
            bulk_cdn_domains: Vec::new(),
            pinned_tcp_target: None,
            strict_pinned_target: false,
            loopback_adapter: None,
        };
        let base_input = |ipv6_policy: &'static str| MihomoConfigInput {
            gateway_mode: "off",
            route_mode: "rule",
            listen_port: 7890,
            redir_port: DEFAULT_REDIR_PORT,
            tproxy_port: DEFAULT_TPROXY_PORT,
            dns_port: 1053,
            routing_mark: None,
            allow_lan: false,
            ipv6_policy,
            cn_bypass: true,
            adblock_enabled: false,
            template_preset: "none",
            custom_rules: &[],
            topology: None,
            subscription_profile: None,
            template: None,
            bridge_port: 41234,
            bridge_secret: "s",
            ctrl_port: 49090,
            ctrl_secret: "c",
            extra_exclude_ips: &[],
        };

        // 1. R7 P1-10: Default `prefer_ipv4` MUST keep top-level `ipv6: true` and `dns.ipv6: true`
        //    (so Mihomo's intercepted DNS resolver resolves AAAA-only corporate hosts) while
        //    explicitly clearing `tun.inet6-address: []` so IPv6 traffic bypasses TUN directly!
        let pref_v4 = render_game_only_mihomo_config_with_iface_check(
            &base_input("prefer_ipv4"),
            None,
            None,
            &gb,
            &|_| false,
        );
        assert!(pref_v4.yaml.lines().any(|l| l == "ipv6: true"));
        let dns_pref = yaml_top_section(&pref_v4.yaml, "dns");
        assert_eq!(yaml_scalar_in_section(&dns_pref, "ipv6").as_deref(), Some("true"));
        let tun_pref = yaml_top_section(&pref_v4.yaml, "tun");
        assert_eq!(
            yaml_scalar_in_section(&tun_pref, "inet6-address").as_deref(),
            Some("[]"),
            "prefer_ipv4 GameOnly must keep TUN IPv4-only via empty inet6-address while enabling DNS AAAA (R7 P1-10)"
        );

        // `dual_stack` keeps `ipv6: true`, `dns.ipv6: true`, and does NOT suppress `tun.inet6-address`.
        let dual = render_game_only_mihomo_config_with_iface_check(
            &base_input("dual_stack"),
            None,
            None,
            &gb,
            &|_| false,
        );
        assert!(dual.yaml.lines().any(|l| l == "ipv6: true"));
        let dns_dual = yaml_top_section(&dual.yaml, "dns");
        assert_eq!(yaml_scalar_in_section(&dns_dual, "ipv6").as_deref(), Some("true"));
        let tun_dual = yaml_top_section(&dual.yaml, "tun");
        assert_eq!(yaml_scalar_in_section(&tun_dual, "inet6-address"), None);

        // Explicit `disable` suppresses both top-level `ipv6: false` and `dns.ipv6: false`.
        let dis = render_game_only_mihomo_config_with_iface_check(
            &base_input("disable"),
            None,
            None,
            &gb,
            &|_| false,
        );
        assert!(dis.yaml.lines().any(|l| l == "ipv6: false"));
        let dns_dis = yaml_top_section(&dis.yaml, "dns");
        assert_eq!(yaml_scalar_in_section(&dns_dis, "ipv6").as_deref(), Some("false"));

        // 2. R7 P1-11: Sole Daily upstream referencing absent `#WorkProxy` MUST be dropped and
        //    fall back to `"system"`, while genuine local OS interface bindings (`#Ethernet`,
        //    `#Wi-Fi%202`, `dhcp://Ethernet`) and built-ins (`#DIRECT`, `#h3=true&ecs=...`)
        //    are preserved — across BOTH `nameserver` AND `global_override.dns.nameserver_policy`!
        let only_absent_tuning = AdvancedVpnSettings {
            dns_nameservers: Some(vec![
                "https://1.1.1.1/dns-query#WorkProxy".into(),
                "ts://tailscale-dns".into(),
                "dhcp://MissingAdapter".into(),
            ]),
            ..Default::default()
        };
        let fallback_sys = render_game_only_mihomo_config_with_iface_check(
            &base_input("prefer_ipv4"),
            Some(&only_absent_tuning),
            None,
            &gb,
            &|iface| matches!(iface, "Ethernet" | "Wi-Fi 2"),
        );
        let ns_fallback = yaml_nested_list(&yaml_top_section(&fallback_sys.yaml, "dns"), "nameserver");
        assert_eq!(
            ns_fallback,
            vec!["system".to_string()],
            "when all inherited Daily DNS upstreams depend on absent proxies, GameOnly must fall back to system (R7 P1-11)"
        );

        let mixed_tuning = AdvancedVpnSettings {
            dns_nameservers: Some(vec![
                "https://1.1.1.1/dns-query#WorkProxy".into(),
                "https://8.8.8.8/dns-query#Ethernet".into(),
                "https://9.9.9.9/dns-query#h3=true&Wi-Fi%202".into(),
                "https://223.5.5.5/dns-query#DIRECT".into(),
                "https://1.12.12.12/dns-query#h3=true&ecs=1.2.3.4/24".into(),
                "dhcp://Ethernet".into(),
            ]),
            ..Default::default()
        };
        let mut ov = ParsedProfileOverride::default();
        ov.dns.nameserver_policy.insert(
            "+.corp.internal".into(),
            vec![
                "10.0.0.53#Ethernet".into(),
                "https://1.1.1.1/dns-query#WorkProxy".into(),
            ],
        );
        ov.dns.nameserver_policy.insert(
            "+.dead-proxy-only.internal".into(),
            vec!["https://1.1.1.1/dns-query#WorkProxy".into()],
        );
        ov.dns.nameserver_policy.insert(
            "rule-set:corp-domains".into(),
            vec!["10.0.0.53".into()],
        );
        // R8 P1-02: Comma-separated key mixing a corporate domain with a `rule-set:` subkey
        // MUST strip `rule-set:corp-private` (which would fail `mihomo -t` with empty
        // `rule-providers`) while keeping `+.corp-mixed.internal`!
        ov.dns.nameserver_policy.insert(
            "+.corp-mixed.internal,rule-set:corp-private".into(),
            vec!["10.0.0.54".into()],
        );
        ov.dns.nameserver_policy.insert(
            "rule-set:only-a,rule-set:only-b".into(),
            vec!["10.0.0.55".into()],
        );

        let mixed = render_game_only_mihomo_config_with_iface_check(
            &base_input("prefer_ipv4"),
            Some(&mixed_tuning),
            Some(&ov),
            &gb,
            &|iface| matches!(iface, "Ethernet" | "Wi-Fi 2"),
        );
        let ns_mixed = yaml_nested_list(&yaml_top_section(&mixed.yaml, "dns"), "nameserver");
        assert_eq!(
            ns_mixed,
            vec![
                "https://8.8.8.8/dns-query#Ethernet".to_string(),
                "https://9.9.9.9/dns-query#h3=true&Wi-Fi%202".to_string(),
                "https://223.5.5.5/dns-query#DIRECT".to_string(),
                "https://1.12.12.12/dns-query#h3=true&ecs=1.2.3.4/24".to_string(),
                "dhcp://Ethernet".to_string(),
            ],
            "GameOnly must preserve genuine OS interfaces, built-ins, and param-only fragments while dropping absent proxy groups (R7 P1-11)"
        );
        assert!(mixed.yaml.contains("\"+.corp.internal\": \"10.0.0.53#Ethernet\""));
        assert!(
            mixed.yaml.contains("\"+.corp-mixed.internal\": \"10.0.0.54\""),
            "comma-separated nameserver-policy key must preserve valid domain while stripping rule-set subkey (R8 P1-02): {}",
            mixed.yaml
        );
        assert!(!mixed.yaml.contains("#WorkProxy"));
        assert!(!mixed.yaml.contains("dead-proxy-only.internal"));
        assert!(!mixed.yaml.contains("rule-set:corp-domains"));
        assert!(!mixed.yaml.contains("rule-set:corp-private"));
        assert!(!mixed.yaml.contains("rule-set:only-a"));
    }
}
