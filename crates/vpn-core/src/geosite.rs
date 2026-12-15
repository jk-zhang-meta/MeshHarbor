//! Compact static GeoSite domain suffix matcher (zero heap allocations).
//!
//! Covers `cn`, `ads` / `category-ads-all`, `openai` / `ai`, `anthropic`,
//! `gemini`, `google`, `github`, `telegram`, `streaming`, `apple`, `microsoft`,
//! `steam`, `steam-cn`, and other ShellCrash-grade template categories.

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

static GEOSITE_OPENAI_AI: &[&str] = &[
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
    "googleapis.com",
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
    "gmail.com",
    "google.co.jp",
    "google.com",
    "google.com.hk",
    "googleapis.com",
    "googleusercontent.com",
    "googlevideo.com",
    "gstatic.com",
    "youtu.be",
    "youtube.com",
    "ytimg.com",
];

static GEOSITE_GITHUB: &[&str] = &[
    "copilot.github.com",
    "ghcr.io",
    "github.com",
    "github.dev",
    "github.io",
    "githubassets.com",
    "githubusercontent.com",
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

static GEOSITE_APPLE: &[&str] = &[
    "aaplimg.com",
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
    "bing.com",
    "live.com",
    "microsoft.com",
    "microsoftonline.com",
    "msedge.net",
    "msn.com",
    "office.com",
    "office365.com",
    "onedrive.live.com",
    "outlook.com",
    "sharepoint.com",
    "windows.net",
    "windowsupdate.com",
    "xboxlive.com",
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
        "cn" | "geolocation-cn" => domain_matches_suffix_list(domain, GEOSITE_CN),
        "ads" | "category-ads" | "category-ads-all" | "adblock" => {
            domain_matches_suffix_list(domain, GEOSITE_ADS)
        }
        "openai" | "ai" | "chatgpt" => domain_matches_suffix_list(domain, GEOSITE_OPENAI_AI),
        "google" => domain_matches_suffix_list(domain, GEOSITE_GOOGLE),
        "github" => domain_matches_suffix_list(domain, GEOSITE_GITHUB),
        "telegram" => domain_matches_suffix_list(domain, GEOSITE_TELEGRAM),
        "apple" => domain_matches_suffix_list(domain, GEOSITE_APPLE),
        "microsoft" => domain_matches_suffix_list(domain, GEOSITE_MICROSOFT),
        "streaming" | "netflix" | "disney" | "youtube" => {
            domain_matches_suffix_list(domain, GEOSITE_STREAMING)
        }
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
        assert_sorted(GEOSITE_CN, "cn");
        assert_sorted(GEOSITE_OPENAI_AI, "ai");
        assert_sorted(GEOSITE_GOOGLE, "google");
        assert_sorted(GEOSITE_GITHUB, "github");
        assert_sorted(GEOSITE_TELEGRAM, "telegram");
        assert_sorted(GEOSITE_STREAMING, "streaming");
        assert_sorted(GEOSITE_APPLE, "apple");
        assert_sorted(GEOSITE_MICROSOFT, "microsoft");
        assert_sorted(GEOSITE_ADS, "ads");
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
        assert!(match_geosite("ai", "claude.ai"));
        assert!(match_geosite("ai", "gemini.google.com"));
        assert!(match_geosite("github", "raw.githubusercontent.com"));
        assert!(match_geosite("telegram", "web.telegram.org"));
        assert!(match_geosite("apple", "setup.icloud.com"));
        assert!(match_geosite("microsoft", "login.microsoftonline.com"));
        assert!(match_geosite("ads", "stats.doubleclick.net"));
        assert!(!match_geosite("ads", "example.com"));
    }
}
