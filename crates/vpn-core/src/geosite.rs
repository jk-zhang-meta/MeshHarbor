//! Compact static GeoSite domain suffix matcher (zero heap allocations).
//!
//! Acts as an embedded lightweight `geosite.dat` for server-downloaded ClashMeta
//! templates (covering `cn`, `private`, `ads`, `proxy`/`gfw`, AI providers,
//! dev/scholar, streaming, social, commerce, and platform categories).

static GEOSITE_PRIVATE: &[&str] = &[
    "home.arpa",
    "internal",
    "intranet",
    "lan",
    "local",
    "localdomain",
    "localhost",
];

static GEOSITE_CN: &[&str] = &[
    "12306.cn",
    "126.com",
    "163.com",
    "1688.com",
    "360.cn",
    "360buyimg.com",
    "ac.cn",
    "alicdn.com",
    "alipay.com",
    "alipayobjects.com",
    "aliyun.com",
    "aliyuncs.com",
    "amap.com",
    "autonavi.com",
    "baidu.com",
    "bdimg.com",
    "bdstatic.com",
    "biliapi.com",
    "biliapi.net",
    "bilibili.com",
    "boc.cn",
    "bytedance.com",
    "byteimg.com",
    "cmbchina.com",
    "cn",
    "com.cn",
    "csdn.net",
    "ctrip.com",
    "dianping.com",
    "didiglobal.com",
    "dingtalk.com",
    "douban.com",
    "douyin.com",
    "douyinpic.com",
    "douyinvod.com",
    "edu.cn",
    "ele.me",
    "feishu.cn",
    "gitee.com",
    "gov.cn",
    "gtimg.com",
    "hdslb.com",
    "hicloud.com",
    "huawei.com",
    "huaweicloud.com",
    "icbc.com.cn",
    "iqiyi.com",
    "jd.com",
    "kuaishou.com",
    "lenovo.com",
    "meituan.com",
    "mi.com",
    "miui.com",
    "myqcloud.com",
    "net.cn",
    "netease.com",
    "oppo.com",
    "org.cn",
    "pinduoduo.com",
    "qpic.cn",
    "qq.com",
    "sina.com.cn",
    "snssdk.com",
    "taobao.com",
    "tencent.com",
    "tenpay.com",
    "tmall.com",
    "toutiao.com",
    "trip.com",
    "vivo.com",
    "wechat.com",
    "weibo.cn",
    "weibo.com",
    "weixin.qq.com",
    "wps.cn",
    "xhscdn.com",
    "xiaohongshu.com",
    "xiaojukeji.com",
    "xiaomi.com",
    "yangkeduo.com",
    "youku.com",
    "zhihu.com",
    "zhimg.com",
];

static GEOSITE_OPENAI: &[&str] = &[
    "ai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "openai.com",
    "openaiassets.blob.core.windows.net",
    "sora.com",
];

static GEOSITE_ANTHROPIC: &[&str] = &[
    "anthropic.com",
    "clau.de",
    "claude.ai",
    "claude.app",
    "claude.com",
    "claudeusercontent.com",
];

static GEOSITE_XAI: &[&str] = &[
    "grok.com",
    "grok.x.com",
    "grokipedia.com",
    "grokusercontent.com",
    "x.ai",
];

static GEOSITE_PERPLEXITY: &[&str] = &["perplexity.ai", "perplexity.com", "pplx.ai"];

static GEOSITE_CURSOR: &[&str] = &[
    "anysphere.co",
    "cursor-cdn.com",
    "cursor.com",
    "cursor.sh",
    "cursorapi.com",
    "cursorvm.com",
];

static GEOSITE_GEMINI: &[&str] = &[
    "aistudio.google.com",
    "alkalimakersuite-pa.clients6.google.com",
    "antigravity.google",
    "bard.google.com",
    "cloudaicompanion.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "deepmind.com",
    "deepmind.google",
    "gemini.google.com",
    "gemini.gstatic.com",
    "geminiweb-pa.clients6.google.com",
    "generativelanguage.googleapis.com",
    "jules.google",
    "makersuite.google.com",
    "notebook.google",
    "notebooklm-pa.googleapis.com",
    "notebooklm.google",
    "notebooklm.google.com",
];

static GEOSITE_AI: &[&str] = &[
    "aistudio.google.com",
    "anthropic.com",
    "chatgpt.com",
    "claude.ai",
    "claude.com",
    "cohere.ai",
    "copilot.github.com",
    "cursor.com",
    "cursor.sh",
    "deepmind.com",
    "gemini.google.com",
    "generativelanguage.googleapis.com",
    "githubcopilot.com",
    "grok.com",
    "huggingface.co",
    "midjourney.com",
    "mistral.ai",
    "oaistatic.com",
    "oaiusercontent.com",
    "openai.com",
    "perplexity.ai",
    "poe.com",
    "x.ai",
];

static GEOSITE_GOOGLE: &[&str] = &[
    "android.com",
    "chromium.org",
    "firebaseio.com",
    "g.co",
    "ggpht.com",
    "gmail.com",
    "google.co.jp",
    "google.co.uk",
    "google.com",
    "google.com.hk",
    "google.com.tw",
    "googleapis.com",
    "googleusercontent.com",
    "googlevideo.com",
    "gstatic.com",
    "gvt1.com",
    "gvt2.com",
    "withgoogle.com",
    "youtu.be",
    "youtube.com",
    "ytimg.com",
];

static GEOSITE_GITHUB: &[&str] = &[
    "copilot.github.com",
    "gh.io",
    "ghcr.io",
    "git.io",
    "github.com",
    "github.dev",
    "github.io",
    "githubapp.com",
    "githubassets.com",
    "githubstatus.com",
    "githubusercontent.com",
    "mavenregistryv2prod.blob.core.windows.net",
    "npmregistryv2prod.blob.core.windows.net",
    "nugetregistryv2prod.blob.core.windows.net",
    "octocaptcha.com",
    "productionresultssa0.blob.core.windows.net",
    "productionresultssa1.blob.core.windows.net",
    "productionresultssa2.blob.core.windows.net",
    "productionresultssa3.blob.core.windows.net",
    "productionresultssa4.blob.core.windows.net",
    "productionresultssa5.blob.core.windows.net",
    "productionresultssa6.blob.core.windows.net",
    "productionresultssa7.blob.core.windows.net",
    "productionresultssa8.blob.core.windows.net",
    "productionresultssa9.blob.core.windows.net",
    "rubygemsregistryv2prod.blob.core.windows.net",
];

static GEOSITE_GITLAB: &[&str] = &["gitlab-static.net", "gitlab.com", "gitlab.io", "gitlab.net"];

static GEOSITE_DOCKER: &[&str] = &["dhi.io", "docker.com", "docker.io", "dockerhub.com"];

static GEOSITE_STACKEXCHANGE: &[&str] = &[
    "askubuntu.com",
    "mathoverflow.net",
    "serverfault.com",
    "sstatic.net",
    "stackapps.com",
    "stackexchange.com",
    "stackoverflow.com",
    "superuser.com",
];

static GEOSITE_SCHOLAR: &[&str] = &[
    "aclanthology.org",
    "acm.org",
    "arxiv.org",
    "biorxiv.org",
    "cambridge.org",
    "doi.org",
    "elsevier.com",
    "ieee.org",
    "jstor.org",
    "medrxiv.org",
    "mlr.press",
    "nature.com",
    "openreview.net",
    "orcid.org",
    "oup.com",
    "pubmed.ncbi.nlm.nih.gov",
    "researchgate.net",
    "scholar.google.com",
    "science.org",
    "sciencedirect.com",
    "semanticscholar.org",
    "springer.com",
    "wiley.com",
];

static GEOSITE_BBC: &[&str] = &[
    "bbc.co.uk",
    "bbc.com",
    "bbc.in",
    "bbci.co.uk",
    "bbcverticals.com",
];

static GEOSITE_DISCORD: &[&str] = &[
    "discord.co",
    "discord.com",
    "discord.gg",
    "discord.media",
    "discordapp.com",
    "discordapp.net",
];

static GEOSITE_WHATSAPP: &[&str] = &["wa.me", "whatsapp.com", "whatsapp.net"];

static GEOSITE_REDDIT: &[&str] = &[
    "redd.it",
    "reddit.com",
    "redditmail.com",
    "redditmedia.com",
    "redditstatic.com",
];

static GEOSITE_TWITCH: &[&str] = &[
    "ext-twitch.tv",
    "jtvnw.net",
    "ttvnw.net",
    "twitch.tv",
    "twitchcdn.net",
    "twitchsvc.net",
];

static GEOSITE_NOTION: &[&str] = &["notion-static.com", "notion.com", "notion.site", "notion.so"];

static GEOSITE_ZOOM: &[&str] = &["zoom.com", "zoom.us", "zoomcdn.com", "zoomgov.com"];

static GEOSITE_NETFLIX: &[&str] = &[
    "fast.com",
    "netflix.com",
    "netflix.net",
    "nflxext.com",
    "nflximg.com",
    "nflximg.net",
    "nflxso.net",
    "nflxvideo.net",
];

static GEOSITE_DISNEY: &[&str] = &[
    "bamgrid.com",
    "disney-plus.net",
    "disney.com",
    "disneyaccount.com",
    "disneyplus.com",
    "disneystreaming.com",
    "dssott.com",
    "espn.com",
    "hulu.com",
    "huluim.com",
    "marvel.com",
    "mydisney.com",
    "starott.com",
];

static GEOSITE_HBO: &[&str] = &[
    "cinemax.com",
    "discomax.com",
    "hbo.com",
    "hbogo.com",
    "hbomax.com",
    "hbomaxcdn.com",
    "hbonow.com",
    "max.com",
];

static GEOSITE_PRIMEVIDEO: &[&str] = &[
    "aiv-cdn.net",
    "aiv-delivery.net",
    "amazonprimevideo.com",
    "amazonvideo.com",
    "d1v5ir2lpwr8os.cloudfront.net",
    "d22qjgkvxw22r6.cloudfront.net",
    "d25xi40x97liuc.cloudfront.net",
    "dmqdd6hw24ucf.cloudfront.net",
    "primevideo.com",
    "pv-cdn.net",
];

static GEOSITE_YOUTUBE: &[&str] = &[
    "ggpht.com",
    "googlevideo.com",
    "youtu.be",
    "youtube-nocookie.com",
    "youtube.com",
    "youtubei.googleapis.com",
    "yt.be",
    "ytimg.com",
];

static GEOSITE_SPOTIFY: &[&str] = &[
    "audio-ak-spotify-com.akamaized.net",
    "pscdn.co",
    "scdn.co",
    "spoti.fi",
    "spotify.com",
    "spotifycdn.com",
    "spotifycdn.net",
];

static GEOSITE_TIKTOK: &[&str] = &[
    "byteoversea.com",
    "ibytedtos.com",
    "ibyteimg.com",
    "ipstatp.com",
    "muscdn.com",
    "musical.ly",
    "sgpstatp.com",
    "tik-tokapi.com",
    "tiktok.com",
    "tiktokcdn-us.com",
    "tiktokcdn.com",
    "tiktokv.com",
];

static GEOSITE_BAHAMUT: &[&str] = &[
    "bahamut.akamaized.net",
    "bahamut.com.tw",
    "gamer-cds.cdn.hinet.net",
    "gamer.com.tw",
    "gamer2-cds.cdn.hinet.net",
];

static GEOSITE_PAYPAL: &[&str] = &["paypal.com", "paypal.me", "paypalobjects.com"];

static GEOSITE_CRYPTO: &[&str] = &[
    "binance.com",
    "binance.us",
    "bitfinex.com",
    "bitget.com",
    "bnbstatic.com",
    "bybit.com",
    "coinbase.com",
    "coingecko.com",
    "coinmarketcap.com",
    "etherscan.io",
    "gate.io",
    "kraken.com",
    "kucoin.com",
    "metamask.io",
    "okx.com",
    "uniswap.org",
];

static GEOSITE_TWITTER: &[&str] = &["t.co", "tweetdeck.com", "twimg.com", "twitter.com", "x.com"];

static GEOSITE_INSTAGRAM: &[&str] = &["cdninstagram.com", "instagr.am", "instagram.com"];

static GEOSITE_FACEBOOK: &[&str] = &[
    "facebook.com",
    "fb.com",
    "fb.me",
    "fbcdn.net",
    "fbsbx.com",
    "messenger.com",
    "threads.net",
];

static GEOSITE_TELEGRAM: &[&str] = &[
    "cdn-telegram.org",
    "t.me",
    "tdesktop.com",
    "telegra.ph",
    "telegram.me",
    "telegram.org",
    "telesco.pe",
];

static GEOSITE_ICLOUD: &[&str] = &[
    "apple-cloudkit.com",
    "icloud-content.com",
    "icloud.com",
    "icloud.com.cn",
    "me.com",
];

static GEOSITE_APPLE: &[&str] = &[
    "aaplimg.com",
    "apple",
    "apple-cloudkit.com",
    "apple-dns.net",
    "apple.com",
    "apple.news",
    "cdn-apple.com",
    "icloud-content.com",
    "icloud.com",
    "itunes.apple.com",
    "me.com",
    "mzstatic.com",
];

static GEOSITE_MICROSOFT: &[&str] = &[
    "azure.com",
    "azureedge.net",
    "bing.com",
    "blob.core.windows.net",
    "live.com",
    "live.net",
    "microsoft.com",
    "microsoftapp.net",
    "microsoftonline.com",
    "msedge.net",
    "msftconnecttest.com",
    "msftncsi.com",
    "msn.com",
    "office.com",
    "office365.com",
    "onedrive.live.com",
    "outlook.com",
    "sfx.ms",
    "sharepoint.com",
    "visualstudio.com",
    "windows.com",
    "windows.net",
    "windowsupdate.com",
    "xboxlive.com",
];

static GEOSITE_STEAM_CN: &[&str] = &[
    "csgo.wmsj.cn",
    "dl.steam.clngaa.com",
    "dl.steam.ksyna.com",
    "dota2.wmsj.cn",
    "st.dl.bscstorage.net",
    "st.dl.eccdnx.com",
    "st.dl.pinyuncloud.com",
    "steamcontent.com",
    "steampowered.com.8686c.com",
    "steamstatic.com.8686c.com",
    "steamusercontent.com",
    "wmsjsteam.com",
    "xz.pphimalayanrt.com",
];

static GEOSITE_STEAM: &[&str] = &[
    "s.team",
    "steam-chat.com",
    "steamcdn-a.akamaihd.net",
    "steamcommunity.com",
    "steamgames.com",
    "steampowered.com",
    "steamstatic.com",
    "steamstore-a.akamaihd.net",
    "valvesoftware.com",
];

static GEOSITE_AMAZON: &[&str] = &[
    "amazon.co.jp",
    "amazon.co.uk",
    "amazon.com",
    "amazon.de",
    "amazonaws.com",
    "media-amazon.com",
    "ssl-images-amazon.com",
];

static GEOSITE_BILIBILI: &[&str] = &[
    "b23.tv",
    "biliapi.com",
    "biliapi.net",
    "bilibili.com",
    "bilibili.tv",
    "biligame.com",
    "bilivideo.com",
    "hdslb.com",
];

static GEOSITE_STREAMING: &[&str] = &[
    "bamgrid.com",
    "bbc.co.uk",
    "dazn.com",
    "disneyplus.com",
    "googlevideo.com",
    "hbomax.com",
    "hulu.com",
    "max.com",
    "netflix.com",
    "nflximg.net",
    "nflxso.net",
    "nflxvideo.net",
    "primevideo.com",
    "scdn.co",
    "spotify.com",
    "tiktok.com",
    "tiktokcdn.com",
    "tiktokv.com",
    "ttvnw.net",
    "twitch.tv",
    "youtube.com",
];

static GEOSITE_PROXY: &[&str] = &[
    "cloudflare.com",
    "fastly-edge.com",
    "fastly.net",
    "medium.com",
    "substack.com",
    "wikimedia.org",
    "wikipedia.org",
    "wordpress.com",
];

static GEOSITE_ADS: &[&str] = &[
    "ad.qq.com",
    "adjust.com",
    "adnxs.com",
    "ads.facebook.com",
    "ads.tiktok.com",
    "ads.twitter.com",
    "adservice.google.com",
    "adsrvr.org",
    "applovin.com",
    "appsflyer.com",
    "branch.io",
    "chartboost.com",
    "cpro.baidu.com",
    "criteo.com",
    "doubleclick.net",
    "e.qq.com",
    "flurry.com",
    "gdt.qq.com",
    "google-analytics.com",
    "googleadservices.com",
    "googlesyndication.com",
    "hm.baidu.com",
    "inmobi.com",
    "ironsrc.com",
    "mmstat.com",
    "mopub.com",
    "openx.net",
    "outbrain.com",
    "pangolin-sdk-toutiao.com",
    "pglstatp-toutiao.com",
    "pos.baidu.com",
    "pubmatic.com",
    "rubiconproject.com",
    "scorecardresearch.com",
    "taboola.com",
    "tanx.com",
    "umeng.com",
    "unityads.unity3d.com",
    "vungle.com",
];

/// Returns `true` if `domain` (exact or subdomain) matches any entry in sorted `suffixes`.
pub fn domain_matches_suffix_list(domain: &str, suffixes: &[&str]) -> bool {
    let clean = domain.trim().trim_end_matches('.');
    if clean.is_empty() {
        return false;
    }
    let lower = clean.to_ascii_lowercase();
    let mut slice: &str = &lower;
    loop {
        if suffixes.binary_search(&slice).is_ok() {
            return true;
        }
        match slice.find('.') {
            Some(pos) if pos + 1 < slice.len() => slice = &slice[pos + 1..],
            _ => return false,
        }
    }
}

/// Match a Clash/Shadowrocket `GEOSITE,<category>` rule against `domain`.
pub fn match_geosite(category: &str, domain: &str) -> bool {
    match category.trim().to_ascii_lowercase().as_str() {
        "private" => domain_matches_suffix_list(domain, GEOSITE_PRIVATE),
        "cn" | "geolocation-cn" | "direct" => domain_matches_suffix_list(domain, GEOSITE_CN),
        "ads" | "category-ads" | "category-ads-all" | "adblock" | "reject" => {
            domain_matches_suffix_list(domain, GEOSITE_ADS)
        }
        "openai" | "chatgpt" => domain_matches_suffix_list(domain, GEOSITE_OPENAI),
        "anthropic" | "claude" => domain_matches_suffix_list(domain, GEOSITE_ANTHROPIC),
        "xai" | "grok" => domain_matches_suffix_list(domain, GEOSITE_XAI),
        "perplexity" => domain_matches_suffix_list(domain, GEOSITE_PERPLEXITY),
        "cursor" => domain_matches_suffix_list(domain, GEOSITE_CURSOR),
        "gemini" | "google-gemini" => domain_matches_suffix_list(domain, GEOSITE_GEMINI),
        "ai" => domain_matches_suffix_list(domain, GEOSITE_AI),
        "google" => domain_matches_suffix_list(domain, GEOSITE_GOOGLE),
        "github" | "github-affinity" => domain_matches_suffix_list(domain, GEOSITE_GITHUB),
        "gitlab" => domain_matches_suffix_list(domain, GEOSITE_GITLAB),
        "docker" => domain_matches_suffix_list(domain, GEOSITE_DOCKER),
        "stackexchange" => domain_matches_suffix_list(domain, GEOSITE_STACKEXCHANGE),
        "scholar" => domain_matches_suffix_list(domain, GEOSITE_SCHOLAR),
        "bbc" | "bbcimg" => domain_matches_suffix_list(domain, GEOSITE_BBC),
        "discord" => domain_matches_suffix_list(domain, GEOSITE_DISCORD),
        "whatsapp" => domain_matches_suffix_list(domain, GEOSITE_WHATSAPP),
        "reddit" => domain_matches_suffix_list(domain, GEOSITE_REDDIT),
        "twitch" => domain_matches_suffix_list(domain, GEOSITE_TWITCH),
        "notion" => domain_matches_suffix_list(domain, GEOSITE_NOTION),
        "zoom" => domain_matches_suffix_list(domain, GEOSITE_ZOOM),
        "netflix" => domain_matches_suffix_list(domain, GEOSITE_NETFLIX),
        "disney" => domain_matches_suffix_list(domain, GEOSITE_DISNEY),
        "hbo" => domain_matches_suffix_list(domain, GEOSITE_HBO),
        "primevideo" => domain_matches_suffix_list(domain, GEOSITE_PRIMEVIDEO),
        "youtube" => domain_matches_suffix_list(domain, GEOSITE_YOUTUBE),
        "spotify" => domain_matches_suffix_list(domain, GEOSITE_SPOTIFY),
        "tiktok" => domain_matches_suffix_list(domain, GEOSITE_TIKTOK),
        "bahamut" => domain_matches_suffix_list(domain, GEOSITE_BAHAMUT),
        "paypal" => domain_matches_suffix_list(domain, GEOSITE_PAYPAL),
        "crypto" | "cryptocurrency" => domain_matches_suffix_list(domain, GEOSITE_CRYPTO),
        "twitter" => domain_matches_suffix_list(domain, GEOSITE_TWITTER),
        "instagram" => domain_matches_suffix_list(domain, GEOSITE_INSTAGRAM),
        "facebook" => domain_matches_suffix_list(domain, GEOSITE_FACEBOOK),
        "telegram" => domain_matches_suffix_list(domain, GEOSITE_TELEGRAM),
        "icloud" => domain_matches_suffix_list(domain, GEOSITE_ICLOUD),
        "apple" => domain_matches_suffix_list(domain, GEOSITE_APPLE),
        "microsoft" => domain_matches_suffix_list(domain, GEOSITE_MICROSOFT),
        "steam-cn" | "steam@cn" => domain_matches_suffix_list(domain, GEOSITE_STEAM_CN),
        "steam" => domain_matches_suffix_list(domain, GEOSITE_STEAM),
        "amazon" => domain_matches_suffix_list(domain, GEOSITE_AMAZON),
        "bilibili" => domain_matches_suffix_list(domain, GEOSITE_BILIBILI),
        "streaming" => domain_matches_suffix_list(domain, GEOSITE_STREAMING),
        "proxy" | "gfw" => domain_matches_suffix_list(domain, GEOSITE_PROXY),
        _ => false,
    }
}

pub fn is_ad_domain(domain: &str) -> bool {
    domain_matches_suffix_list(domain, GEOSITE_ADS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_sorted(list: &[&str], name: &str) {
        for w in list.windows(2) {
            assert!(
                w[0] < w[1],
                "geosite {name} not strictly sorted: {} >= {}",
                w[0],
                w[1]
            );
        }
    }

    #[test]
    fn all_geosite_tables_are_strictly_sorted() {
        let tables: &[(&str, &[&str])] = &[
            ("private", GEOSITE_PRIVATE),
            ("cn", GEOSITE_CN),
            ("openai", GEOSITE_OPENAI),
            ("anthropic", GEOSITE_ANTHROPIC),
            ("xai", GEOSITE_XAI),
            ("perplexity", GEOSITE_PERPLEXITY),
            ("cursor", GEOSITE_CURSOR),
            ("gemini", GEOSITE_GEMINI),
            ("ai", GEOSITE_AI),
            ("google", GEOSITE_GOOGLE),
            ("github", GEOSITE_GITHUB),
            ("gitlab", GEOSITE_GITLAB),
            ("docker", GEOSITE_DOCKER),
            ("stackexchange", GEOSITE_STACKEXCHANGE),
            ("scholar", GEOSITE_SCHOLAR),
            ("bbc", GEOSITE_BBC),
            ("discord", GEOSITE_DISCORD),
            ("whatsapp", GEOSITE_WHATSAPP),
            ("reddit", GEOSITE_REDDIT),
            ("twitch", GEOSITE_TWITCH),
            ("notion", GEOSITE_NOTION),
            ("zoom", GEOSITE_ZOOM),
            ("netflix", GEOSITE_NETFLIX),
            ("disney", GEOSITE_DISNEY),
            ("hbo", GEOSITE_HBO),
            ("primevideo", GEOSITE_PRIMEVIDEO),
            ("youtube", GEOSITE_YOUTUBE),
            ("spotify", GEOSITE_SPOTIFY),
            ("tiktok", GEOSITE_TIKTOK),
            ("bahamut", GEOSITE_BAHAMUT),
            ("paypal", GEOSITE_PAYPAL),
            ("crypto", GEOSITE_CRYPTO),
            ("twitter", GEOSITE_TWITTER),
            ("instagram", GEOSITE_INSTAGRAM),
            ("facebook", GEOSITE_FACEBOOK),
            ("telegram", GEOSITE_TELEGRAM),
            ("icloud", GEOSITE_ICLOUD),
            ("apple", GEOSITE_APPLE),
            ("microsoft", GEOSITE_MICROSOFT),
            ("steam-cn", GEOSITE_STEAM_CN),
            ("steam", GEOSITE_STEAM),
            ("amazon", GEOSITE_AMAZON),
            ("bilibili", GEOSITE_BILIBILI),
            ("streaming", GEOSITE_STREAMING),
            ("proxy", GEOSITE_PROXY),
            ("ads", GEOSITE_ADS),
        ];
        for (name, list) in tables {
            assert_sorted(list, name);
        }
    }

    #[test]
    fn geosite_exact_and_subdomain_matching() {
        assert!(match_geosite("cn", "www.qq.com"));
        assert!(match_geosite("cn", "weixin.qq.com."));
        assert!(match_geosite("cn", "api.bilibili.com"));
        assert!(match_geosite("cn", "tsinghua.edu.cn"));
        assert!(!match_geosite("cn", "notqq.com"));
        assert!(!match_geosite("cn", "openai.com"));

        assert!(match_geosite("openai", "api.openai.com"));
        assert!(match_geosite("openai", "openaiassets.blob.core.windows.net"));
        assert!(match_geosite("ai", "claude.ai"));
        assert!(match_geosite("gemini", "gemini.google.com"));
        assert!(match_geosite("gemini", "geminiweb-pa.clients6.google.com"));
        assert!(match_geosite("github", "raw.githubusercontent.com"));
        assert!(match_geosite(
            "github",
            "productionresultssa0.blob.core.windows.net"
        ));
        assert!(match_geosite("telegram", "web.telegram.org"));
        assert!(match_geosite("icloud", "www.icloud.com.cn"));
        assert!(match_geosite("apple", "app-site-association.networking.apple"));
        assert!(match_geosite("microsoft", "login.microsoftonline.com"));
        assert!(match_geosite("steam-cn", "steamusercontent.com"));
        assert!(match_geosite("ads", "stats.doubleclick.net"));
        assert!(!match_geosite("ads", "example.com"));
    }
}
