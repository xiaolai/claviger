//! URL parsing, Public Suffix List (PSL) eTLD+1 extraction, subdomain/path tokenization,
//! and curated bidirectional bilingual domain/brand alias graph.

use std::sync::OnceLock;

use crate::normalize::{normalize_simple, tokenize_ascii_fast};

/// Parsed components extracted from a vault URI or browser origin.
#[derive(Debug, Clone, Default)]
pub struct ParsedUri {
    pub raw_display: String,
    pub scheme: String,
    pub host: String,
    pub etld1: String,
    pub subdomain_tokens: Vec<String>,
    pub path_tokens: Vec<String>,
    /// True if `app://` or `androidapp://` native app URI.
    pub is_app_uri: bool,
}

/// Common 2-level public suffixes (compact PSL subset covering major ccTLDs & cloud platforms).
static TWO_LEVEL_PUBLIC_SUFFIXES: &[&str] = &[
    "ac.jp",
    "ac.uk",
    "appspot.com",
    "azurewebsites.net",
    "cloudfront.net",
    "co.id",
    "co.il",
    "co.in",
    "co.jp",
    "co.kr",
    "co.nz",
    "co.th",
    "co.uk",
    "co.za",
    "com.ar",
    "com.au",
    "com.br",
    "com.cn",
    "com.es",
    "com.hk",
    "com.mx",
    "com.my",
    "com.ph",
    "com.pl",
    "com.sg",
    "com.tr",
    "com.tw",
    "com.ua",
    "com.vn",
    "edu.au",
    "edu.cn",
    "edu.hk",
    "edu.tw",
    "github.io",
    "gov.au",
    "gov.cn",
    "gov.hk",
    "gov.tw",
    "gov.uk",
    "herokuapp.com",
    "ne.jp",
    "net.au",
    "net.cn",
    "netlify.app",
    "or.jp",
    "org.au",
    "org.cn",
    "org.hk",
    "org.tw",
    "org.uk",
    "pages.dev",
    "vercel.app",
    "workers.dev",
];

fn is_two_level_public_suffix(suffix: &str) -> bool {
    TWO_LEVEL_PUBLIC_SUFFIXES.binary_search(&suffix).is_ok()
}

/// Extracts eTLD+1 from a normalized lowercase hostname (zero-Vec fast path).
pub fn extract_etld1(host: &str) -> String {
    extract_etld1_str(host).to_owned()
}

/// Zero-allocation slice version of [`extract_etld1`].
pub fn extract_etld1_str(host: &str) -> &str {
    let clean = host.trim_matches('.');
    if clean.is_empty() {
        return "";
    }
    if clean == "localhost"
        || clean.contains(':')
        || clean.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return clean;
    }
    let Some(last_dot) = clean.rfind('.') else {
        return clean;
    };
    let Some(second_dot) = clean[..last_dot].rfind('.') else {
        return clean;
    };
    let last_two = &clean[second_dot + 1..];
    if is_two_level_public_suffix(last_two) {
        if let Some(third_dot) = clean[..second_dot].rfind('.') {
            return &clean[third_dot + 1..];
        }
        return clean;
    }
    last_two
}

/// Parses a URI (`https://console.aws.amazon.com/ec2`, `app://com.apple.Safari`, bare host, etc.).
pub fn parse_uri(raw: &str) -> Option<ParsedUri> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (scheme, rest) = if let Some(pos) = trimmed.find("://") {
        (trimmed[..pos].to_ascii_lowercase(), &trimmed[pos + 3..])
    } else {
        (String::new(), trimmed)
    };

    let is_app_uri = matches!(scheme.as_str(), "app" | "androidapp" | "iosapp");

    // Split authority and path/query/fragment
    let path_start = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut authority = &rest[..path_start];
    let path_and_rest = &rest[path_start..];

    // Strip credentials if present
    if let Some(at_pos) = authority.rfind('@') {
        authority = &authority[at_pos + 1..];
    }

    // Strip port (handling bracketed IPv6)
    let host_raw = if authority.starts_with('[') {
        authority
            .find(']')
            .map(|end| &authority[1..end])
            .unwrap_or(authority)
    } else if let Some(colon) = authority.rfind(':') {
        &authority[..colon]
    } else {
        authority
    };

    let host = host_raw.trim().to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }

    let etld1 = if is_app_uri {
        host.clone()
    } else {
        extract_etld1(&host)
    };

    let mut subdomain_tokens = Vec::new();
    for label in host.split('.') {
        if label.is_empty() || label == "www" {
            continue;
        }
        if label.len() <= 2 && matches!(label, "cn" | "uk" | "jp" | "hk" | "tw" | "io" | "co") {
            continue;
        }
        if matches!(label, "com" | "net" | "org" | "gov" | "edu" | "app" | "dev") {
            continue;
        }
        subdomain_tokens.push(label.to_owned());
        if label.contains('-') {
            for part in label.split('-') {
                if part.len() >= 2 {
                    subdomain_tokens.push(part.to_owned());
                }
            }
        }
    }

    let mut path_tokens = Vec::new();
    let path_only = path_and_rest.split(['?', '#']).next().unwrap_or("");
    if !path_only.is_empty() && path_only != "/" {
        tokenize_ascii_fast(path_only, &mut path_tokens);
        path_tokens.retain(|t| t.len() >= 2);
    }

    let display = if !path_only.is_empty() && path_only != "/" {
        format!("{host}{path_only}")
    } else {
        host.clone()
    };

    Some(ParsedUri {
        raw_display: display,
        scheme,
        host,
        etld1,
        subdomain_tokens,
        path_tokens,
        is_app_uri,
    })
}

/// Curated bidirectional bilingual domain/brand alias groups.
/// All entries must be normalized lowercase (Simplified Chinese for CJK).
static ALIAS_GROUPS: &[&[&str]] = &[
    &["x.com", "twitter.com", "twitter", "tweet"],
    &["gmail.com", "mail.google.com", "google.com", "google", "gmail"],
    &[
        "live.com",
        "outlook.com",
        "outlook.live.com",
        "office.com",
        "microsoftonline.com",
        "login.microsoftonline.com",
        "azure.com",
        "portal.azure.com",
        "microsoft.com",
        "microsoft",
        "azure",
        "msft",
        "outlook",
        "hotmail.com",
    ],
    &["icloud.com", "appleid.apple.com", "apple.com", "apple", "icloud"],
    &["aws.amazon.com", "console.aws.amazon.com", "amazonaws.com", "aws", "amazon"],
    &["github.com", "github", "gh"],
    &["gitlab.com", "gitlab"],
    &["alipay.com", "alipay", "zfb", "支付宝", "zhifubao"],
    &["wechat.com", "weixin.qq.com", "mp.weixin.qq.com", "wechat", "weixin", "wx", "微信"],
    &["qq.com", "mail.qq.com", "tencent.com", "tencent", "qq", "腾讯"],
    &["icbc.com.cn", "icbc", "中国工商银行", "工商银行", "工行", "gsyh"],
    &["cmbchina.com", "cmb", "招商银行", "招行", "zsyh"],
    &["boc.cn", "bankofchina.com", "boc", "中国银行", "中行", "zgyh"],
    &["ccb.com", "ccb", "中国建设银行", "建设银行", "建行", "jsyh"],
    &["abchina.com", "abc", "中国农业银行", "农业银行", "农行", "nyyh"],
    &["bankcomm.com", "bocom", "交通银行", "交行", "jtyh"],
    &["12306.cn", "12306", "中国铁路", "铁路", "火车票"],
    &["taobao.com", "tmall.com", "taobao", "tmall", "tb", "淘宝", "天猫"],
    &["jd.com", "jingdong", "jd", "京东"],
    &["bilibili.com", "bilibili", "b站", "bili", "哔哩哔哩"],
    &["douyin.com", "tiktok.com", "douyin", "tiktok", "抖音"],
    &["baidu.com", "baidu", "百度"],
    &["weibo.com", "weibo", "wb", "微博"],
    &["zhihu.com", "zhihu", "知乎"],
    &["xiaohongshu.com", "xhs", "rednote", "小红书"],
    &["meituan.com", "meituan", "美团"],
    &["ctrip.com", "trip.com", "ctrip", "携程"],
    &["cloudflare.com", "dash.cloudflare.com", "cloudflare", "cf"],
    &["stripe.com", "dashboard.stripe.com", "stripe"],
    &["facebook.com", "fb.com", "meta.com", "facebook", "fb", "meta"],
    &["instagram.com", "instagram", "ig"],
    &["linkedin.com", "linkedin"],
    &["youtube.com", "youtu.be", "youtube", "yt"],
    &["reddit.com", "reddit"],
    &["openai.com", "chatgpt.com", "openai", "chatgpt"],
    &["anthropic.com", "claude.ai", "anthropic", "claude"],
    &["paypal.com", "paypal"],
    &["chase.com", "jpmorgan.com", "chase"],
    &["bankofamerica.com", "bofa", "boa"],
    &["amex", "american express", "americanexpress.com", "americanexpress"],
    &["163.com", "126.com", "netease.com", "netease", "网易"],
    &["aliyun.com", "alibabacloud.com", "aliyun", "阿里云"],
    &["cloud.tencent.com", "qcloud.com", "腾讯云"],
    &["huawei.com", "huaweicloud.com", "huawei", "华为"],
    &["xiaomi.com", "mi.com", "xiaomi", "小米"],
    &["feishu.cn", "larksuite.com", "feishu", "lark", "飞书"],
    &["dingtalk.com", "dingtalk", "钉钉"],
    &["notion.so", "notion.site", "notion"],
    &["slack.com", "slack"],
    &["discord.com", "discord"],
    &["figma.com", "figma"],
    &["linear.app", "linear"],
    &["vercel.com", "vercel"],
    &["digitalocean.com", "digitalocean"],
    &["hetzner.com", "hetzner"],
    &["tailscale.com", "tailscale"],
    &["postgresql", "postgres", "pg"],
    &["naver.com", "naver", "네이버", "neibeo"],
    &["kakao.com", "kakao", "카카오"],
    &["samsung.com", "samsung", "삼성", "samseong"],
    &["rakuten.co.jp", "rakuten", "らくてん", "楽天"],
    &["yandex.ru", "yandex", "яндекс"],
    &["sberbank.ru", "sberbank", "sber", "сбербанк"],
];

static ALIAS_LOOKUP: OnceLock<Vec<(&'static str, u16)>> = OnceLock::new();

fn alias_lookup_table() -> &'static [(&'static str, u16)] {
    ALIAS_LOOKUP
        .get_or_init(|| {
            let mut pairs = Vec::with_capacity(280);
            for (gid, group) in ALIAS_GROUPS.iter().enumerate() {
                for &entry in *group {
                    pairs.push((entry, gid as u16));
                }
            }
            pairs.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(&b.1)));
            pairs
        })
        .as_slice()
}

/// Zero-allocation O(log N) lookup of alias group IDs for an already-normalized lowercase term.
pub fn push_alias_group_ids_norm(norm: &str, out: &mut Vec<u16>) {
    if norm.is_empty() {
        return;
    }
    let table = alias_lookup_table();
    let mut probe = |needle: &str| {
        let start = table.partition_point(|&(k, _)| k < needle);
        for &(k, gid) in &table[start..] {
            if k != needle {
                break;
            }
            if !out.contains(&gid) {
                out.push(gid);
            }
        }
    };
    probe(norm);
    if norm.contains('.') {
        let etld = extract_etld1_str(norm);
        if !etld.is_empty() && etld != norm {
            probe(etld);
        }
    }
}

/// Returns all alias group IDs matching `term` (exact match or host/eTLD+1 match).
pub fn alias_group_ids_for(term: &str) -> Vec<u16> {
    let mut ids = Vec::new();
    if term.is_ascii() && !term.bytes().any(|b| b.is_ascii_uppercase()) {
        push_alias_group_ids_norm(term, &mut ids);
        return ids;
    }
    let norm = normalize_simple(term);
    push_alias_group_ids_norm(&norm, &mut ids);
    ids
}

/// Returns all sibling aliases for a given query term (excluding the term itself).
pub fn expand_aliases(term: &str) -> Vec<&'static str> {
    let norm = normalize_simple(term);
    if norm.is_empty() {
        return Vec::new();
    }
    let etld = if norm.contains('.') {
        extract_etld1(&norm)
    } else {
        String::new()
    };
    let mut out = Vec::new();
    for group in ALIAS_GROUPS {
        if group
            .iter()
            .any(|&entry| entry == norm || (!etld.is_empty() && entry == etld))
        {
            for &entry in *group {
                if entry != norm && !out.contains(&entry) {
                    out.push(entry);
                }
            }
        }
    }
    out
}

/// Maps a native desktop/mobile `bundle_id` (e.g. `com.github.GitHubClient`) into
/// domain/brand tokens for Quick Access context boosting.
pub fn bundle_id_tokens(bundle_id: &str) -> Vec<String> {
    let lower = bundle_id.trim().to_ascii_lowercase();
    let mut out = Vec::new();
    for seg in lower.split('.') {
        if seg.len() < 2
            || matches!(
                seg,
                "com" | "org" | "net" | "app" | "mac" | "ios" | "desktop" | "client" | "apple"
            )
        {
            continue;
        }
        out.push(seg.to_owned());
        tokenize_ascii_fast(seg, &mut out);
    }
    out.sort();
    out.dedup();
    out
}
