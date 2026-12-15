//! Built-in Zero-Subscription ShellCrash-Grade 40+ Service Template Group Catalog.
//!
//! Compiles a [`VpnTopologySnapshot`] (visible granted Exits, dynamic Regions,
//! granted Entries, `allow_direct_exit`, Admin `TransitPolicy`, `user_vpn_token`,
//! `credential_rev`) + user per-group selections + custom rules + [`TemplatePreset`]
//! directly into a ready-to-run [`CompiledProfile`] without any external subscription!

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::subscription::{
    COMPILED_PROFILE_VERSION, CompiledProfile, OutboundConfig, OutboundProtocol, PolicyGroupConfig,
    PolicyGroupKind,
};
pub use crate::topology::{
    AdminTransitPolicy, TransitPolicyMode, VpnEntryNodeInfo, VpnExitNodeInfo, VpnProtocolEndpoint,
    VpnTopologySnapshot, region_group_name,
};

// Canonical Meta Group Names
pub const GROUP_NODE_SELECT: &str = "🚀 节点选择";
pub const GROUP_AUTO_SELECT: &str = "♻️ 自动选择";
pub const GROUP_FAILOVER: &str = "🔄 故障转移";
pub const GROUP_LOAD_BALANCE: &str = "⚖️ 负载均衡";

// Canonical Base Group Names
pub const GROUP_DOMESTIC: &str = "🧭 国内优先";
pub const GROUP_ADBLOCK: &str = "🛡 广告拦截";
pub const GROUP_FINAL: &str = "🐟 漏网之鱼";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemplatePreset {
    /// Complete ShellCrash-grade 40+ service template catalog.
    #[default]
    Full,
    /// Essential daily AI + Dev + Streaming + Social + Base groups.
    Essential,
    /// Minimal Meta + Region/Exit + Domestic + AdBlock + Final groups.
    Minimal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateCategory {
    Ai,
    DevProd,
    MediaSocial,
    TechCommerceGaming,
    Base,
}

#[derive(Debug, Clone, Copy)]
pub struct ServiceTemplateDef {
    pub name: &'static str,
    pub category: TemplateCategory,
    pub essential: bool,
    /// Default target if the user has not explicitly selected one.
    pub default_target: &'static str,
    /// Whether `DIRECT` should be offered in this group's options.
    pub offer_direct: bool,
    /// Whether `REJECT` should be offered in this group's options.
    pub offer_reject: bool,
    /// Rule patterns WITHOUT trailing action (target group is appended automatically,
    /// unless a rule starts with `!RAW:` which emits the literal rule verbatim).
    pub rules: &'static [&'static str],
}

/// Complete ShellCrash-grade 40+ Service Template Group catalog.
///
/// Order matters:
/// - AdBlock runs first so ad trackers are rejected before service rules.
/// - Specific AI/Dev/Media domains run BEFORE generic Google / Microsoft / Apple / CN rules.
/// - Steam CN CDN rules route to `🧭 国内优先` BEFORE overseas Steam domains route to `🎮 Steam`.
pub static SERVICE_TEMPLATE_CATALOG: &[ServiceTemplateDef] = &[
    // ── Base: AdBlock (evaluated early) ───────────────────────────────────
    ServiceTemplateDef {
        name: GROUP_ADBLOCK,
        category: TemplateCategory::Base,
        essential: true,
        default_target: "REJECT",
        offer_direct: true,
        offer_reject: true,
        rules: &[
            "GEOSITE,category-ads-all",
            "DOMAIN-SUFFIX,doubleclick.net",
            "DOMAIN-SUFFIX,googleadservices.com",
            "DOMAIN-SUFFIX,googlesyndication.com",
            "DOMAIN-SUFFIX,adservice.google.com",
            "DOMAIN-SUFFIX,ads.facebook.com",
            "DOMAIN-SUFFIX,ads.tiktok.com",
            "DOMAIN-SUFFIX,ads.twitter.com",
            "DOMAIN-SUFFIX,umeng.com",
            "DOMAIN-SUFFIX,gdt.qq.com",
        ],
    },
    // ── AI (9 groups) ─────────────────────────────────────────────────────
    ServiceTemplateDef {
        name: "OpenAI · ChatGPT",
        category: TemplateCategory::Ai,
        essential: true,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,openai.com",
            "DOMAIN-SUFFIX,chatgpt.com",
            "DOMAIN-SUFFIX,oaistatic.com",
            "DOMAIN-SUFFIX,oaiusercontent.com",
            "DOMAIN-SUFFIX,ai.com",
            "DOMAIN-SUFFIX,sora.com",
            "DOMAIN-KEYWORD,openai",
        ],
    },
    ServiceTemplateDef {
        name: "Anthropic · Claude",
        category: TemplateCategory::Ai,
        essential: true,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,anthropic.com",
            "DOMAIN-SUFFIX,claude.ai",
            "DOMAIN-SUFFIX,claude.com",
            "DOMAIN-SUFFIX,claudeusercontent.com",
            "DOMAIN-KEYWORD,anthropic",
        ],
    },
    ServiceTemplateDef {
        name: "Google · Gemini",
        category: TemplateCategory::Ai,
        essential: true,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN,gemini.google.com",
            "DOMAIN,aistudio.google.com",
            "DOMAIN,makersuite.google.com",
            "DOMAIN,bard.google.com",
            "DOMAIN,generativelanguage.googleapis.com",
            "DOMAIN,alkalimakersuite-pa.clients6.google.com",
            "DOMAIN-SUFFIX,deepmind.com",
            "DOMAIN-SUFFIX,deepmind.google",
            "DOMAIN-SUFFIX,notebooklm.google.com",
            "DOMAIN-SUFFIX,jules.google.com",
        ],
    },
    ServiceTemplateDef {
        name: "xAI · Grok",
        category: TemplateCategory::Ai,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,x.ai",
            "DOMAIN-SUFFIX,grok.com",
            "DOMAIN-SUFFIX,grok.x.com",
        ],
    },
    ServiceTemplateDef {
        name: "Cursor",
        category: TemplateCategory::Ai,
        essential: true,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,cursor.com",
            "DOMAIN-SUFFIX,cursor.sh",
            "DOMAIN-SUFFIX,cursor-cdn.com",
            "DOMAIN-SUFFIX,cursorapi.com",
        ],
    },
    ServiceTemplateDef {
        name: "Perplexity",
        category: TemplateCategory::Ai,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,perplexity.ai",
            "DOMAIN-SUFFIX,pplx.ai",
        ],
    },
    ServiceTemplateDef {
        name: "Microsoft · Copilot",
        category: TemplateCategory::Ai,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,copilot.microsoft.com",
            "DOMAIN-SUFFIX,copilot.github.com",
            "DOMAIN-SUFFIX,githubcopilot.com",
            "DOMAIN,sydney.bing.com",
            "DOMAIN,edgeservices.bing.com",
        ],
    },
    ServiceTemplateDef {
        name: "Meta · AI",
        category: TemplateCategory::Ai,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,meta.ai",
            "DOMAIN-SUFFIX,llama.meta.com",
            "DOMAIN-SUFFIX,ai.meta.com",
        ],
    },
    ServiceTemplateDef {
        name: "🤖 其它 AI",
        category: TemplateCategory::Ai,
        essential: true,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,mistral.ai",
            "DOMAIN-SUFFIX,cohere.ai",
            "DOMAIN-SUFFIX,cohere.com",
            "DOMAIN-SUFFIX,poe.com",
            "DOMAIN-SUFFIX,huggingface.co",
            "DOMAIN-SUFFIX,hf.co",
            "DOMAIN-SUFFIX,midjourney.com",
            "DOMAIN-SUFFIX,replicate.com",
            "DOMAIN-SUFFIX,together.ai",
            "DOMAIN-SUFFIX,groq.com",
            "DOMAIN-SUFFIX,openrouter.ai",
            "DOMAIN-SUFFIX,civitai.com",
            "DOMAIN-SUFFIX,character.ai",
            "DOMAIN-SUFFIX,suno.ai",
            "DOMAIN-SUFFIX,suno.com",
            "DOMAIN-SUFFIX,runwayml.com",
            "DOMAIN-SUFFIX,elevenlabs.io",
            "DOMAIN-SUFFIX,v0.dev",
            "DOMAIN-SUFFIX,windsurf.com",
            "DOMAIN-SUFFIX,codeium.com",
        ],
    },
    // ── Dev / Productivity (5 groups) ─────────────────────────────────────
    ServiceTemplateDef {
        name: "🐱 GitHub",
        category: TemplateCategory::DevProd,
        essential: true,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "GEOSITE,github",
            "DOMAIN-SUFFIX,github.com",
            "DOMAIN-SUFFIX,githubusercontent.com",
            "DOMAIN-SUFFIX,githubassets.com",
            "DOMAIN-SUFFIX,github.io",
            "DOMAIN-SUFFIX,github.dev",
            "DOMAIN-SUFFIX,ghcr.io",
            "DOMAIN-SUFFIX,gist.github.com",
        ],
    },
    ServiceTemplateDef {
        name: "🎓 学术检索",
        category: TemplateCategory::DevProd,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN,scholar.google.com",
            "DOMAIN-SUFFIX,arxiv.org",
            "DOMAIN-SUFFIX,ieee.org",
            "DOMAIN-SUFFIX,acm.org",
            "DOMAIN-SUFFIX,springer.com",
            "DOMAIN-SUFFIX,sciencedirect.com",
            "DOMAIN-SUFFIX,nature.com",
            "DOMAIN-SUFFIX,science.org",
            "DOMAIN-SUFFIX,semanticscholar.org",
            "DOMAIN-SUFFIX,openreview.net",
            "DOMAIN-SUFFIX,researchgate.net",
            "DOMAIN-SUFFIX,orcid.org",
            "DOMAIN-SUFFIX,doi.org",
            "DOMAIN-SUFFIX,jstor.org",
        ],
    },
    ServiceTemplateDef {
        name: "📝 Notion",
        category: TemplateCategory::DevProd,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,notion.so",
            "DOMAIN-SUFFIX,notion.site",
            "DOMAIN-SUFFIX,notion.com",
            "DOMAIN-SUFFIX,notion-static.com",
        ],
    },
    ServiceTemplateDef {
        name: "📹 Zoom",
        category: TemplateCategory::DevProd,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,zoom.us",
            "DOMAIN-SUFFIX,zoom.com",
            "DOMAIN-SUFFIX,zoomgov.com",
            "DOMAIN-SUFFIX,zoomcdn.com",
        ],
    },
    ServiceTemplateDef {
        name: "🔐 共享认证",
        category: TemplateCategory::DevProd,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,auth0.com",
            "DOMAIN-SUFFIX,okta.com",
            "DOMAIN-SUFFIX,oktacdn.com",
            "DOMAIN-SUFFIX,clerk.com",
            "DOMAIN-SUFFIX,clerk.dev",
            "DOMAIN-SUFFIX,hcaptcha.com",
            "DOMAIN-SUFFIX,recaptcha.net",
            "DOMAIN-SUFFIX,challenges.cloudflare.com",
            "DOMAIN-SUFFIX,turnstile.cloudflare.com",
            "DOMAIN-SUFFIX,1password.com",
            "DOMAIN-SUFFIX,bitwarden.com",
        ],
    },
    // ── Media & Social (17 groups) ────────────────────────────────────────
    ServiceTemplateDef {
        name: "📺 YouTube",
        category: TemplateCategory::MediaSocial,
        essential: true,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,youtube.com",
            "DOMAIN-SUFFIX,youtu.be",
            "DOMAIN-SUFFIX,googlevideo.com",
            "DOMAIN-SUFFIX,ytimg.com",
            "DOMAIN-SUFFIX,ggpht.com",
            "DOMAIN-SUFFIX,youtubei.googleapis.com",
        ],
    },
    ServiceTemplateDef {
        name: "🎬 Netflix",
        category: TemplateCategory::MediaSocial,
        essential: true,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,netflix.com",
            "DOMAIN-SUFFIX,netflix.net",
            "DOMAIN-SUFFIX,nflximg.com",
            "DOMAIN-SUFFIX,nflximg.net",
            "DOMAIN-SUFFIX,nflxso.net",
            "DOMAIN-SUFFIX,nflxvideo.net",
            "DOMAIN-SUFFIX,nflxext.com",
            "DOMAIN-SUFFIX,fast.com",
        ],
    },
    ServiceTemplateDef {
        name: "🐭 Disney+",
        category: TemplateCategory::MediaSocial,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,disneyplus.com",
            "DOMAIN-SUFFIX,disney-plus.net",
            "DOMAIN-SUFFIX,bamgrid.com",
            "DOMAIN-SUFFIX,dssott.com",
            "DOMAIN-SUFFIX,disneystreaming.com",
        ],
    },
    ServiceTemplateDef {
        name: "🍿 HBO",
        category: TemplateCategory::MediaSocial,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,hbo.com",
            "DOMAIN-SUFFIX,hbomax.com",
            "DOMAIN-SUFFIX,hbomaxcdn.com",
            "DOMAIN-SUFFIX,max.com",
            "DOMAIN-SUFFIX,hbonow.com",
        ],
    },
    ServiceTemplateDef {
        name: "🎬 Prime Video",
        category: TemplateCategory::MediaSocial,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,primevideo.com",
            "DOMAIN-SUFFIX,aiv-cdn.net",
            "DOMAIN-SUFFIX,aiv-delivery.net",
            "DOMAIN-SUFFIX,amazonvideo.com",
            "DOMAIN-SUFFIX,pv-cdn.net",
        ],
    },
    ServiceTemplateDef {
        name: "🎵 Spotify",
        category: TemplateCategory::MediaSocial,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,spotify.com",
            "DOMAIN-SUFFIX,scdn.co",
            "DOMAIN-SUFFIX,spotifycdn.com",
            "DOMAIN-SUFFIX,pscdn.co",
            "DOMAIN-SUFFIX,spoti.fi",
        ],
    },
    ServiceTemplateDef {
        name: "📱 TikTok",
        category: TemplateCategory::MediaSocial,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,tiktok.com",
            "DOMAIN-SUFFIX,tiktokcdn.com",
            "DOMAIN-SUFFIX,tiktokv.com",
            "DOMAIN-SUFFIX,musical.ly",
            "DOMAIN-SUFFIX,byteoversea.com",
            "DOMAIN-SUFFIX,ibytedtos.com",
        ],
    },
    ServiceTemplateDef {
        name: "📲 Telegram",
        category: TemplateCategory::MediaSocial,
        essential: true,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "GEOSITE,telegram",
            "DOMAIN-SUFFIX,telegram.org",
            "DOMAIN-SUFFIX,telegram.me",
            "DOMAIN-SUFFIX,t.me",
            "DOMAIN-SUFFIX,tdesktop.com",
            "DOMAIN-SUFFIX,telegra.ph",
            "DOMAIN-SUFFIX,telesco.pe",
            "IP-CIDR,91.108.4.0/22,no-resolve",
            "IP-CIDR,91.108.8.0/22,no-resolve",
            "IP-CIDR,91.108.12.0/22,no-resolve",
            "IP-CIDR,91.108.16.0/22,no-resolve",
            "IP-CIDR,91.108.56.0/22,no-resolve",
            "IP-CIDR,149.154.160.0/20,no-resolve",
        ],
    },
    ServiceTemplateDef {
        name: "🐦 Twitter",
        category: TemplateCategory::MediaSocial,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,twitter.com",
            "DOMAIN-SUFFIX,x.com",
            "DOMAIN-SUFFIX,twimg.com",
            "DOMAIN-SUFFIX,t.co",
            "DOMAIN-SUFFIX,tweetdeck.com",
        ],
    },
    ServiceTemplateDef {
        name: "📸 Instagram",
        category: TemplateCategory::MediaSocial,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,instagram.com",
            "DOMAIN-SUFFIX,cdninstagram.com",
            "DOMAIN-SUFFIX,instagr.am",
        ],
    },
    ServiceTemplateDef {
        name: "💬 Facebook",
        category: TemplateCategory::MediaSocial,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,facebook.com",
            "DOMAIN-SUFFIX,fb.com",
            "DOMAIN-SUFFIX,fbcdn.net",
            "DOMAIN-SUFFIX,fbsbx.com",
            "DOMAIN-SUFFIX,messenger.com",
            "DOMAIN-SUFFIX,threads.net",
        ],
    },
    ServiceTemplateDef {
        name: "💬 Discord",
        category: TemplateCategory::MediaSocial,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,discord.com",
            "DOMAIN-SUFFIX,discord.gg",
            "DOMAIN-SUFFIX,discordapp.com",
            "DOMAIN-SUFFIX,discordapp.net",
            "DOMAIN-SUFFIX,discord.media",
        ],
    },
    ServiceTemplateDef {
        name: "💬 WhatsApp",
        category: TemplateCategory::MediaSocial,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,whatsapp.com",
            "DOMAIN-SUFFIX,whatsapp.net",
            "DOMAIN-SUFFIX,wa.me",
        ],
    },
    ServiceTemplateDef {
        name: "👽 Reddit",
        category: TemplateCategory::MediaSocial,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,reddit.com",
            "DOMAIN-SUFFIX,redd.it",
            "DOMAIN-SUFFIX,redditmedia.com",
            "DOMAIN-SUFFIX,redditstatic.com",
        ],
    },
    ServiceTemplateDef {
        name: "🎮 Twitch",
        category: TemplateCategory::MediaSocial,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,twitch.tv",
            "DOMAIN-SUFFIX,ttvnw.net",
            "DOMAIN-SUFFIX,jtvnw.net",
            "DOMAIN-SUFFIX,twitchcdn.net",
        ],
    },
    ServiceTemplateDef {
        name: "📺 Bilibili",
        category: TemplateCategory::MediaSocial,
        essential: false,
        default_target: GROUP_DOMESTIC,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,bilibili.com",
            "DOMAIN-SUFFIX,biliapi.com",
            "DOMAIN-SUFFIX,biliapi.net",
            "DOMAIN-SUFFIX,bilivideo.com",
            "DOMAIN-SUFFIX,hdslb.com",
            "DOMAIN-SUFFIX,b23.tv",
        ],
    },
    ServiceTemplateDef {
        name: "🎮 Bahamut",
        category: TemplateCategory::MediaSocial,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,gamer.com.tw",
            "DOMAIN-SUFFIX,bahamut.com.tw",
            "DOMAIN-SUFFIX,hinet.net",
            "DOMAIN,gamer-cds.cdn.hinet.net",
            "DOMAIN,gamer2-cds.cdn.hinet.net",
        ],
    },
    // ── Tech / Commerce / Gaming (8 groups) ───────────────────────────────
    ServiceTemplateDef {
        name: "🍎 Apple",
        category: TemplateCategory::TechCommerceGaming,
        essential: true,
        default_target: GROUP_DOMESTIC,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "GEOSITE,apple",
            "DOMAIN-SUFFIX,apple.com",
            "DOMAIN-SUFFIX,icloud.com",
            "DOMAIN-SUFFIX,icloud-content.com",
            "DOMAIN-SUFFIX,mzstatic.com",
            "DOMAIN-SUFFIX,cdn-apple.com",
            "DOMAIN-SUFFIX,aaplimg.com",
        ],
    },
    ServiceTemplateDef {
        name: "Ⓜ️ Microsoft",
        category: TemplateCategory::TechCommerceGaming,
        essential: true,
        default_target: GROUP_DOMESTIC,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "GEOSITE,microsoft",
            "DOMAIN-SUFFIX,microsoft.com",
            "DOMAIN-SUFFIX,microsoftonline.com",
            "DOMAIN-SUFFIX,live.com",
            "DOMAIN-SUFFIX,office.com",
            "DOMAIN-SUFFIX,office365.com",
            "DOMAIN-SUFFIX,outlook.com",
            "DOMAIN-SUFFIX,bing.com",
            "DOMAIN-SUFFIX,azure.com",
            "DOMAIN-SUFFIX,windowsupdate.com",
        ],
    },
    ServiceTemplateDef {
        name: "🌐 Google 服务",
        category: TemplateCategory::TechCommerceGaming,
        essential: true,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "GEOSITE,google",
            "DOMAIN-SUFFIX,google.com",
            "DOMAIN-SUFFIX,google.com.hk",
            "DOMAIN-SUFFIX,google.co.jp",
            "DOMAIN-SUFFIX,googleapis.com",
            "DOMAIN-SUFFIX,googleusercontent.com",
            "DOMAIN-SUFFIX,gstatic.com",
            "DOMAIN-SUFFIX,gmail.com",
            "DOMAIN-SUFFIX,android.com",
            "DOMAIN-SUFFIX,chromium.org",
            "DOMAIN-SUFFIX,g.co",
        ],
    },
    ServiceTemplateDef {
        name: "🛒 Amazon",
        category: TemplateCategory::TechCommerceGaming,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,amazon.com",
            "DOMAIN-SUFFIX,amazon.co.jp",
            "DOMAIN-SUFFIX,amazon.co.uk",
            "DOMAIN-SUFFIX,amazon.de",
            "DOMAIN-SUFFIX,amazonaws.com",
            "DOMAIN-SUFFIX,media-amazon.com",
            "DOMAIN-SUFFIX,ssl-images-amazon.com",
        ],
    },
    ServiceTemplateDef {
        name: "💰 PayPal",
        category: TemplateCategory::TechCommerceGaming,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,paypal.com",
            "DOMAIN-SUFFIX,paypalobjects.com",
            "DOMAIN-SUFFIX,paypal.me",
        ],
    },
    ServiceTemplateDef {
        name: "🪙 加密货币",
        category: TemplateCategory::TechCommerceGaming,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,binance.com",
            "DOMAIN-SUFFIX,binance.us",
            "DOMAIN-SUFFIX,bnbstatic.com",
            "DOMAIN-SUFFIX,okx.com",
            "DOMAIN-SUFFIX,coinbase.com",
            "DOMAIN-SUFFIX,kraken.com",
            "DOMAIN-SUFFIX,bybit.com",
            "DOMAIN-SUFFIX,gate.io",
            "DOMAIN-SUFFIX,coingecko.com",
            "DOMAIN-SUFFIX,coinmarketcap.com",
            "DOMAIN-SUFFIX,etherscan.io",
            "DOMAIN-SUFFIX,metamask.io",
            "DOMAIN-SUFFIX,uniswap.org",
        ],
    },
    ServiceTemplateDef {
        name: "📰 国际媒体",
        category: TemplateCategory::TechCommerceGaming,
        essential: false,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            "DOMAIN-SUFFIX,bbc.com",
            "DOMAIN-SUFFIX,bbc.co.uk",
            "DOMAIN-SUFFIX,nytimes.com",
            "DOMAIN-SUFFIX,wsj.com",
            "DOMAIN-SUFFIX,economist.com",
            "DOMAIN-SUFFIX,reuters.com",
            "DOMAIN-SUFFIX,bloomberg.com",
            "DOMAIN-SUFFIX,ft.com",
            "DOMAIN-SUFFIX,theguardian.com",
            "DOMAIN-SUFFIX,washingtonpost.com",
            "DOMAIN-SUFFIX,cnn.com",
            "DOMAIN-SUFFIX,apnews.com",
            "DOMAIN-SUFFIX,wikipedia.org",
            "DOMAIN-SUFFIX,wikimedia.org",
            "DOMAIN-SUFFIX,medium.com",
            "DOMAIN-SUFFIX,substack.com",
        ],
    },
    ServiceTemplateDef {
        name: "🎮 Steam",
        category: TemplateCategory::TechCommerceGaming,
        essential: true,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[
            // Steam CN CDN MUST route to Domestic BEFORE general Steam rules!
            "!RAW:DOMAIN-SUFFIX,steamserver.net,🧭 国内优先",
            "!RAW:DOMAIN-SUFFIX,steamcontent.com,🧭 国内优先",
            "!RAW:DOMAIN,dl.steam.clngaa.com,🧭 国内优先",
            "!RAW:DOMAIN,dl.steam.ksyna.com,🧭 国内优先",
            "!RAW:DOMAIN,st.dl.eccdnx.com,🧭 国内优先",
            "!RAW:DOMAIN,st.dl.bscstorage.net,🧭 国内优先",
            "!RAW:DOMAIN,st.dl.pinyuncloud.com,🧭 国内优先",
            "!RAW:DOMAIN,xz.pphimalayanrt.com,🧭 国内优先",
            "!RAW:DOMAIN,steamcdn-a.akamaihd.net,🧭 国内优先",
            // Steam Store / Community / Auth -> 🎮 Steam
            "DOMAIN-SUFFIX,steampowered.com",
            "DOMAIN-SUFFIX,steamcommunity.com",
            "DOMAIN-SUFFIX,steamstatic.com",
            "DOMAIN-SUFFIX,steamgames.com",
            "DOMAIN-SUFFIX,steam-chat.com",
            "DOMAIN-SUFFIX,valvesoftware.com",
        ],
    },
    // ── Base: Domestic & Final ────────────────────────────────────────────
    ServiceTemplateDef {
        name: GROUP_DOMESTIC,
        category: TemplateCategory::Base,
        essential: true,
        default_target: "DIRECT",
        offer_direct: true,
        offer_reject: false,
        rules: &["GEOSITE,cn", "GEOIP,CN"],
    },
    ServiceTemplateDef {
        name: GROUP_FINAL,
        category: TemplateCategory::Base,
        essential: true,
        default_target: GROUP_NODE_SELECT,
        offer_direct: true,
        offer_reject: false,
        rules: &[],
    },
];

/// Return the number of built-in service/base template groups (excluding Meta & dynamic Region/Exit groups).
pub fn service_template_count() -> usize {
    SERVICE_TEMPLATE_CATALOG.len()
}

/// Compile a zero-subscription native MeshHarbor [`CompiledProfile`] from the user's
/// live [`VpnTopologySnapshot`], per-group user selections, custom rules, and [`TemplatePreset`].
pub fn compile_native_profile(
    topology: &VpnTopologySnapshot,
    selections: &HashMap<String, String>,
    custom_rules: &[String],
    preset: TemplatePreset,
) -> CompiledProfile {
    let token_hex = hex::encode(topology.user_vpn_token);

    // 1. Build flow-native OutboundConfig entries for ONLY visible granted Exits
    let mut outbounds = Vec::with_capacity(topology.visible_exits.len());
    let mut exit_display_names = Vec::with_capacity(topology.visible_exits.len());
    let mut region_buckets: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for exit in &topology.visible_exits {
        let display_name = format!("📍 {}", exit.name);
        outbounds.push(OutboundConfig {
            name: display_name.clone(),
            protocol: OutboundProtocol::MeshFlowExit {
                exit_node_id: exit.node_id.clone(),
                overlay_ip: Some(exit.overlay_ip.clone()),
                flow_port: exit.flow_port,
                user_token_hex: Some(token_hex.clone()),
                cred_rev: topology.credential_rev,
                supports_ipv6: exit.supports_ipv6,
                prefer_flow_mode: !topology.allow_direct_exit
                    || !topology.granted_entries.is_empty(),
            },
        });
        exit_display_names.push(display_name.clone());
        let region_name = region_group_name(&exit.region_code, exit.region_label.as_deref());
        region_buckets
            .entry(region_name)
            .or_default()
            .push(display_name);
    }

    let region_names: Vec<String> = region_buckets.keys().cloned().collect();

    // Helper to build standard selection candidates for service groups
    let build_service_options =
        |def: &ServiceTemplateDef, selected_override: Option<&str>| -> Vec<String> {
            let mut opts: Vec<String> = Vec::new();
            let mut push_unique = |val: &str| {
                if !opts.iter().any(|x| x == val) {
                    opts.push(val.to_string());
                }
            };

            if let Some(sel) = selected_override {
                push_unique(sel);
            }
            push_unique(def.default_target);

            if def.name == GROUP_ADBLOCK {
                push_unique("REJECT");
                push_unique("DIRECT");
                return opts;
            }
            if def.name == GROUP_DOMESTIC {
                push_unique("DIRECT");
                push_unique(GROUP_NODE_SELECT);
                for r in &region_names {
                    push_unique(r);
                }
                return opts;
            }

            push_unique(GROUP_NODE_SELECT);
            push_unique(GROUP_AUTO_SELECT);
            push_unique(GROUP_FAILOVER);
            push_unique(GROUP_LOAD_BALANCE);
            for r in &region_names {
                push_unique(r);
            }
            for e in &exit_display_names {
                push_unique(e);
            }
            if def.offer_direct {
                push_unique("DIRECT");
            }
            if def.offer_reject {
                push_unique("REJECT");
            }
            opts
        };

    let mut groups: Vec<PolicyGroupConfig> = Vec::new();

    // 2. Meta Policy Groups (`🚀 节点选择`, `♻️ 自动选择`, `🔄 故障转移`, `⚖️ 负载均衡`)
    let mut main_select_members = Vec::new();
    if let Some(sel) = selections.get(GROUP_NODE_SELECT) {
        main_select_members.push(sel.clone());
    }
    for item in [GROUP_AUTO_SELECT, GROUP_FAILOVER, GROUP_LOAD_BALANCE] {
        if !main_select_members.iter().any(|x| x == item) {
            main_select_members.push(item.to_string());
        }
    }
    for r in &region_names {
        if !main_select_members.iter().any(|x| x == r) {
            main_select_members.push(r.clone());
        }
    }
    for e in &exit_display_names {
        if !main_select_members.iter().any(|x| x == e) {
            main_select_members.push(e.clone());
        }
    }
    if !main_select_members.iter().any(|x| x == "DIRECT") {
        main_select_members.push("DIRECT".to_string());
    }

    groups.push(PolicyGroupConfig {
        name: GROUP_NODE_SELECT.to_string(),
        kind: PolicyGroupKind::Select,
        proxies: main_select_members,
        url: None,
        interval_secs: 300,
        tolerance_ms: 150,
    });
    groups.push(PolicyGroupConfig {
        name: GROUP_AUTO_SELECT.to_string(),
        kind: PolicyGroupKind::UrlTest,
        proxies: exit_display_names.clone(),
        url: Some("http://www.gstatic.com/generate_204".to_string()),
        interval_secs: 120,
        tolerance_ms: 50,
    });
    groups.push(PolicyGroupConfig {
        name: GROUP_FAILOVER.to_string(),
        kind: PolicyGroupKind::Fallback,
        proxies: exit_display_names.clone(),
        url: Some("http://www.gstatic.com/generate_204".to_string()),
        interval_secs: 60,
        tolerance_ms: 50,
    });
    groups.push(PolicyGroupConfig {
        name: GROUP_LOAD_BALANCE.to_string(),
        kind: PolicyGroupKind::LoadBalance,
        proxies: exit_display_names.clone(),
        url: Some("http://www.gstatic.com/generate_204".to_string()),
        interval_secs: 180,
        tolerance_ms: 100,
    });

    // 3. Dynamic Region Groups (containing ONLY visible granted Exits in that region)
    for (region_name, exits_in_region) in &region_buckets {
        let mut members = exits_in_region.clone();
        if let Some(sel) = selections.get(region_name) {
            if let Some(pos) = members.iter().position(|m| m == sel) {
                let item = members.remove(pos);
                members.insert(0, item);
            }
        }
        groups.push(PolicyGroupConfig {
            name: region_name.clone(),
            kind: PolicyGroupKind::UrlTest,
            proxies: members,
            url: Some("http://www.gstatic.com/generate_204".to_string()),
            interval_secs: 120,
            tolerance_ms: 50,
        });
    }

    // 4. Service & Base Template Groups filtered by preset
    let active_defs: Vec<&ServiceTemplateDef> = SERVICE_TEMPLATE_CATALOG
        .iter()
        .filter(|def| match preset {
            TemplatePreset::Full => true,
            TemplatePreset::Essential => def.essential || def.category == TemplateCategory::Base,
            TemplatePreset::Minimal => def.category == TemplateCategory::Base,
        })
        .collect();

    for def in &active_defs {
        let sel = selections.get(def.name).map(String::as_str);
        let proxies = build_service_options(def, sel);
        groups.push(PolicyGroupConfig {
            name: def.name.to_string(),
            kind: PolicyGroupKind::Select,
            proxies,
            url: None,
            interval_secs: 300,
            tolerance_ms: 150,
        });
    }

    // 5. Build rules with NON-OVERRIDABLE SAFETY BYPASSES ALWAYS PREPENDED FIRST
    let mut rules: Vec<String> = Vec::with_capacity(256);
    let mut seen_bypasses: HashSet<String> = HashSet::new();
    let mut push_bypass = |rule: String| {
        if seen_bypasses.insert(rule.clone()) {
            rules.push(rule);
        }
    };

    // Mandatory loopback, link-local, overlay CGNAT safety bypasses
    push_bypass("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".to_string());
    push_bypass("IP-CIDR6,::1/128,DIRECT,no-resolve".to_string());
    push_bypass("IP-CIDR,169.254.0.0/16,DIRECT,no-resolve".to_string());
    push_bypass("IP-CIDR6,fe80::/10,DIRECT,no-resolve".to_string());
    push_bypass("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve".to_string());

    // Control-plane hosts
    for host in &topology.control_plane_hosts {
        let h = host.trim();
        if h.is_empty() {
            continue;
        }
        if let Ok(ip) = h.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => push_bypass(format!("IP-CIDR,{v4}/32,DIRECT,no-resolve")),
                IpAddr::V6(v6) => push_bypass(format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve")),
            }
        } else {
            push_bypass(format!("DOMAIN,{h},DIRECT"));
        }
    }

    // Active Entry/Exit transport IPs (explicit + extracted from endpoints)
    let mut transport_hosts: Vec<&str> = topology
        .transport_bypass_ips
        .iter()
        .map(String::as_str)
        .collect();
    for entry in &topology.granted_entries {
        for ep in &entry.endpoints {
            transport_hosts.push(ep.host.as_str());
        }
    }
    for exit in &topology.visible_exits {
        for ep in &exit.direct_endpoints {
            transport_hosts.push(ep.host.as_str());
        }
    }
    for raw in transport_hosts {
        let h = raw.trim();
        if let Ok(ip) = h.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => push_bypass(format!("IP-CIDR,{v4}/32,DIRECT,no-resolve")),
                IpAddr::V6(v6) => push_bypass(format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve")),
            }
        }
    }

    // User custom rules (after safety bypasses, before built-in service templates)
    for r in custom_rules {
        let t = r.trim();
        if !t.is_empty() && !t.starts_with('#') {
            rules.push(t.to_string());
        }
    }

    // Service template rules (preserving exact precedence order)
    for def in &active_defs {
        for pat in def.rules {
            if let Some(raw_rule) = pat.strip_prefix("!RAW:") {
                rules.push(raw_rule.to_string());
            } else if pat.ends_with(",no-resolve") {
                let base = pat.trim_end_matches(",no-resolve");
                rules.push(format!("{base},{},no-resolve", def.name));
            } else {
                rules.push(format!("{pat},{}", def.name));
            }
        }
    }

    // Connected LAN private bypass (advertised MeshHarbor subnet CIDRs are handled
    // upstream by `overlay.is_overlay_or_service_ip` before RuleEngine runs)
    rules.push("GEOIP,PRIVATE,DIRECT,no-resolve".to_string());
    rules.push(format!("MATCH,{GROUP_FINAL}"));

    CompiledProfile {
        version: COMPILED_PROFILE_VERSION,
        outbounds,
        groups,
        rules,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{RuleAction, RuleEngine};
    use crate::types::RouteMode;

    fn sample_topology() -> VpnTopologySnapshot {
        VpnTopologySnapshot {
            tenant_id: "t-sample".into(),
            visible_exits: vec![
                VpnExitNodeInfo {
                    node_id: "exit-hk-1".into(),
                    name: "HK-BGP-01".into(),
                    overlay_ip: "100.64.0.10".into(),
                    flow_port: 18443,
                    region_code: "HK".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(28),
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                },
                VpnExitNodeInfo {
                    node_id: "exit-jp-1".into(),
                    name: "JP-Tokyo-01".into(),
                    overlay_ip: "100.64.0.11".into(),
                    flow_port: 18443,
                    region_code: "JP".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(45),
                    supports_ipv6: true,
                    direct_endpoints: vec![],
                },
                VpnExitNodeInfo {
                    node_id: "exit-us-1".into(),
                    name: "US-LAX-01".into(),
                    overlay_ip: "100.64.0.12".into(),
                    flow_port: 18443,
                    region_code: "US".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(140),
                    supports_ipv6: true,
                    direct_endpoints: vec![],
                },
            ],
            granted_entries: vec![VpnEntryNodeInfo {
                node_id: "entry-cn-1".into(),
                name: "CN-Entry-GZ".into(),
                overlay_ip: "100.64.0.50".into(),
                flow_port: 18443,
                region_code: "CN".into(),
                online: true,
                rtt_ms: Some(12),
                endpoints: vec![VpnProtocolEndpoint {
                    protocol: "hysteria2".into(),
                    host: "198.51.100.8".into(),
                    port: 8443,
                    sni: Some("entry.example.com".into()),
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
            }],
            allow_direct_exit: true,
            transit_policy: AdminTransitPolicy::default(),
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x22u8; 32],
            credential_rev: 7,
            control_plane_hosts: vec!["www.itachi.fans".into()],
            transport_bypass_ips: vec!["203.0.113.5".into()],
            mesh_subnet_cidrs: vec!["10.42.0.0/16".into()],
            client_region_code: None,
        }
    }

    #[test]
    fn built_in_40_plus_service_templates_compile_and_route_accurately() {
        let topo = sample_topology();
        let mut selections = HashMap::new();
        selections.insert("Anthropic · Claude".into(), "🇺🇸 美国".into());
        selections.insert("OpenAI · ChatGPT".into(), "🇯🇵 日本".into());

        let profile = compile_native_profile(&topo, &selections, &[], TemplatePreset::Full);

        // Must have 40+ service/base groups + 4 meta + 3 dynamic region groups
        assert!(service_template_count() >= 40);
        assert!(profile.groups.len() >= 45);
        assert_eq!(profile.outbounds.len(), 3);

        // Dynamic region groups contain ONLY visible granted Exits in each region
        let hk = profile.groups.iter().find(|g| g.name == "🇭🇰 香港").unwrap();
        assert_eq!(hk.proxies, vec!["📍 HK-BGP-01"]);
        let us = profile.groups.iter().find(|g| g.name == "🇺🇸 美国").unwrap();
        assert_eq!(us.proxies, vec!["📍 US-LAX-01"]);

        // User selection applied as first option
        let claude = profile
            .groups
            .iter()
            .find(|g| g.name == "Anthropic · Claude")
            .unwrap();
        assert_eq!(claude.proxies[0], "🇺🇸 美国");

        let engine = RuleEngine::build(
            RouteMode::Rule,
            GROUP_NODE_SELECT.to_string(),
            false,
            &[],
            &profile.rules,
        );

        // AI routing (distinct per provider, beats generic Google/Microsoft)
        assert_eq!(
            engine.evaluate(Some("api.anthropic.com"), None),
            RuleAction::Target("Anthropic · Claude".into())
        );
        assert_eq!(
            engine.evaluate(Some("claude.ai"), None),
            RuleAction::Target("Anthropic · Claude".into())
        );
        assert_eq!(
            engine.evaluate(Some("api.openai.com"), None),
            RuleAction::Target("OpenAI · ChatGPT".into())
        );
        assert_eq!(
            engine.evaluate(Some("gemini.google.com"), None),
            RuleAction::Target("Google · Gemini".into())
        );
        assert_eq!(
            engine.evaluate(Some("www.google.com"), None),
            RuleAction::Target("🌐 Google 服务".into())
        );

        // Steam CN CDN -> Domestic BEFORE Steam Store -> Steam
        assert_eq!(
            engine.evaluate(Some("cdn.steamcontent.com"), None),
            RuleAction::Target(GROUP_DOMESTIC.into())
        );
        assert_eq!(
            engine.evaluate(Some("store.steampowered.com"), None),
            RuleAction::Target("🎮 Steam".into())
        );

        // AdBlock -> 🛡 广告拦截
        assert_eq!(
            engine.evaluate(Some("ads.doubleclick.net"), None),
            RuleAction::Target(GROUP_ADBLOCK.into())
        );

        // Non-overridable safety bypasses (control plane, Entry transport IP, CGNAT, loopback)
        assert_eq!(
            engine.evaluate(Some("www.itachi.fans"), None),
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(None, Some("198.51.100.8".parse().unwrap())),
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(None, Some("203.0.113.5".parse().unwrap())),
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(None, Some("100.64.0.10".parse().unwrap())),
            RuleAction::Direct
        );
        assert_eq!(
            engine.evaluate(None, Some("127.0.0.1".parse().unwrap())),
            RuleAction::Direct
        );

        // Presets shrink cleanly
        let essential = compile_native_profile(&topo, &selections, &[], TemplatePreset::Essential);
        let minimal = compile_native_profile(&topo, &selections, &[], TemplatePreset::Minimal);
        assert!(essential.groups.len() < profile.groups.len());
        assert!(minimal.groups.len() < essential.groups.len());
    }
}
