//! Anti-Phishing Origin, Curated Multi-Tenant PSL eTLD+1 & Frame Verification.
//!
//! Pure-Rust single source of truth mirrored 1:1 with `browser-native/src/origin.js`
//! and verified against `contracts/parity-golden.json`.

use serde::{Deserialize, Serialize};

const MULTI_PART_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.hk", "org.hk", "gov.hk", "edu.hk",
    "com.tw", "org.tw", "gov.tw", "edu.tw",
    "com.sg", "org.sg", "gov.sg", "edu.sg",
    "com.br", "org.br", "net.br", "gov.br", "edu.br",
    "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr",
    "co.nz", "org.nz", "net.nz", "govt.nz", "ac.nz",
    "co.in", "org.in", "net.in", "gov.in", "ac.in",
    "co.za", "org.za", "net.za", "gov.za", "ac.za",
    "com.mx", "org.mx", "com.ar", "com.tr", "co.il", "co.id", "co.th",
    "com.my", "com.ph", "com.vn", "com.ua", "com.pl", "com.sa", "com.eg",
    "com.ng", "co.ke", "or.ke", "ne.ke", "go.ke", "ac.ke", "sc.ke", "me.ke", "mobi.ke", "info.ke",
    "com.co", "com.pe", "com.cl", "com.ve", "com.pk", "com.bd",
    "github.io", "gitlab.io", "pages.dev", "vercel.app", "netlify.app",
    "herokuapp.com", "appspot.com", "web.app", "firebaseapp.com",
    "cloudfront.net", "amazonaws.com", "azurewebsites.net", "azurestaticapps.net",
    "azureedge.net",
    "workers.dev", "fly.dev", "onrender.com", "railway.app", "supabase.co",
    "blogspot.com", "eu.org", "glitch.me", "replit.dev", "replit.app",
    "ngrok.io", "ngrok-free.app", "trycloudflare.com",
    "duckdns.org", "wixsite.com", "notion.site", "webflow.io",
    "ddns.net", "no-ip.org", "hopto.org", "zapto.org", "sytes.net",
    "bounceme.net", "myftp.org", "servehttp.com", "dynu.net", "000webhostapp.com",
    "surge.sh", "now.sh", "deno.dev", "val.run", "koyeb.app", "pythonanywhere.com",
    "bitbucket.io", "sourceforge.io", "readthedocs.io", "gitbook.io",
];

const THREE_PART_PUBLIC_SUFFIXES: &[&str] = &["s3.amazonaws.com", "cloudapp.azure.com"];

const GENERIC_CC_SLDS: &[&str] = &[
    "co", "com", "org", "net", "gov", "govt", "edu", "ac", "mil",
    "go", "or", "ne", "ed", "gr", "lg", "sch", "nhs", "police", "mod",
    "int", "info", "biz", "nom", "pro", "ltd", "plc",
];

const US_STATE_3LABEL_PREFIXES: &[&str] = &[
    "k12", "lib", "cc", "tec", "state", "gen", "dst", "cog", "mus",
];

const DUAL_USE_TENANT_DOMAINS: &[&str] = &[
    "auth0.com", "wordpress.com", "sharepoint.com", "tumblr.com",
    "substack.com", "medium.com", "squarespace.com", "zendesk.com",
    "force.com", "okta.com", "onelogin.com",
];

const CLOUD_MULTI_TENANT_SUFFIXES: &[&str] = &[
    "amazonaws.com",
    "azurestaticapps.net",
    "azurewebsites.net",
    "azureedge.net",
    "azurecontainerapps.io",
    "azurefd.net",
    "trafficmanager.net",
    "windows.net",
    "run.app",
    "googleapis.com",
    "googleusercontent.com",
    "cloudflarestorage.com",
    "myshopify.com",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedWebUrl {
    scheme: String,
    hostname: String,
    port: Option<u16>,
    pathname: String,
}

impl ParsedWebUrl {
    fn origin(&self) -> String {
        let effective_port = match (self.scheme.as_str(), self.port) {
            ("https", Some(443)) | ("http", Some(80)) => None,
            (_, p) => p,
        };
        match effective_port {
            Some(p) => format!("{}://{}:{}", self.scheme, self.hostname, p),
            None => format!("{}://{}", self.scheme, self.hostname),
        }
    }

    fn effective_port_str(&self) -> String {
        match (self.scheme.as_str(), self.port) {
            ("https", Some(443)) | ("http", Some(80)) | (_, None) => String::new(),
            (_, Some(p)) => p.to_string(),
        }
    }
}

fn parse_web_url(raw: &str) -> Option<ParsedWebUrl> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let sep = trimmed.find("://")?;
    let scheme = trimmed[..sep].to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let after_scheme = &trimmed[sep + 3..];
    if after_scheme.is_empty() {
        return None;
    }

    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() {
        return None;
    }
    // Reject userinfo phishing URLs like https://google.com@evil.example
    if authority.contains('@') {
        return None;
    }

    let (hostname, port) = if authority.starts_with('[') {
        let close_bracket = authority.find(']')?;
        let host_part = authority[..=close_bracket].to_ascii_lowercase();
        let rest = &authority[close_bracket + 1..];
        let port = if rest.is_empty() {
            None
        } else if let Some(port_str) = rest.strip_prefix(':') {
            if port_str.is_empty() {
                None
            } else {
                Some(port_str.parse::<u16>().ok()?)
            }
        } else {
            return None;
        };
        (host_part, port)
    } else if let Some(colon) = authority.rfind(':') {
        let host_part = authority[..colon].to_ascii_lowercase();
        let port_str = &authority[colon + 1..];
        if host_part.is_empty() || host_part.contains(':') {
            return None;
        }
        let port = if port_str.is_empty() {
            None
        } else {
            Some(port_str.parse::<u16>().ok()?)
        };
        (host_part, port)
    } else {
        (authority.to_ascii_lowercase(), None)
    };

    if hostname.is_empty() || hostname.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }

    let rest = &after_scheme[authority_end..];
    let path_end = rest.find(['?', '#']).unwrap_or(rest.len());
    let raw_path = &rest[..path_end];
    let pathname = if raw_path.is_empty() {
        "/".to_string()
    } else {
        raw_path.to_string()
    };

    Some(ParsedWebUrl {
        scheme,
        hostname,
        port,
        pathname,
    })
}

fn is_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()))
}

pub fn is_loopback_host(hostname: &str) -> bool {
    let host = hostname.to_ascii_lowercase();
    host == "localhost" || host == "127.0.0.1" || host == "[::1]" || host == "::1"
}

/// Normalize an eligible web origin. Allows HTTPS origins and local dev loopback HTTP.
/// Rejects public HTTP, userinfo URLs, `javascript:`, `data:`, `file:`, etc.
pub fn normalize_allowed_origin(raw_url: &str) -> Option<String> {
    let parsed = parse_web_url(raw_url)?;
    if parsed.scheme == "https" {
        return Some(parsed.origin());
    }
    if parsed.scheme == "http" && is_loopback_host(&parsed.hostname) {
        return Some(parsed.origin());
    }
    None
}

/// Strip query string and fragment before storing or displaying a login URL.
pub fn strip_url_query_and_fragment(raw_url: &str) -> Option<String> {
    let origin = normalize_allowed_origin(raw_url)?;
    let parsed = parse_web_url(raw_url)?;
    Some(format!("{}{}", origin, parsed.pathname))
}

/// Extract eTLD+1 base domain for safe subdomain grouping while isolating public suffixes
/// and cloud multi-tenant hosting suffixes.
pub fn get_base_domain(hostname: &str) -> Option<String> {
    let host = hostname.to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    if host.is_empty() {
        return None;
    }
    if is_loopback_host(host) || is_ipv4(host) || host.contains(':') {
        return Some(host.to_string());
    }
    let labels: Vec<&str> = host.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 2 {
        return Some(host.to_string());
    }
    let len = labels.len();
    let tld = labels[len - 1];
    let sld = labels[len - 2];

    // 3-label US public suffixes such as k12.ca.us and lib.ca.us
    if len >= 3
        && tld == "us"
        && sld.len() == 2
        && US_STATE_3LABEL_PREFIXES.contains(&labels[len - 3])
    {
        return if len >= 4 {
            Some(labels[len - 4..].join("."))
        } else {
            None
        };
    }

    let last_two = format!("{}.{}", sld, tld);

    // Cloud multi-tenant hosting suffixes require exact host match (return None).
    let is_cloud_multi_tenant = CLOUD_MULTI_TENANT_SUFFIXES.contains(&last_two.as_str())
        || (DUAL_USE_TENANT_DOMAINS.contains(&last_two.as_str()) && len >= 3)
        || (len >= 3 && format!("{}.{}.{}", labels[len - 3], sld, tld) == "cloudapp.azure.com");
    if is_cloud_multi_tenant {
        return None;
    }

    if len >= 3 {
        let last_three = format!("{}.{}.{}", labels[len - 3], sld, tld);
        if THREE_PART_PUBLIC_SUFFIXES.contains(&last_three.as_str()) {
            return if len >= 4 {
                Some(labels[len - 4..].join("."))
            } else {
                None
            };
        }
    }

    let is_multi_part_psl = MULTI_PART_PUBLIC_SUFFIXES.contains(&last_two.as_str())
        || (tld.len() == 2 && GENERIC_CC_SLDS.contains(&sld));
    if is_multi_part_psl {
        return if len >= 3 {
            Some(labels[len - 3..].join("."))
        } else {
            None
        };
    }

    Some(last_two)
}

/// Anti-phishing match between a page URL and a stored credential URI.
/// Match modes: `0` = base domain (eTLD+1), `1` = host+port (exact origin), `3` = exact origin+path.
pub fn is_origin_match(page_url: &str, credential_uri: &str, match_mode: u8) -> bool {
    let Some(page_origin) = normalize_allowed_origin(page_url) else {
        return false;
    };
    let Some(cred_origin) = normalize_allowed_origin(credential_uri) else {
        return false;
    };
    let Some(page_parsed) = parse_web_url(page_url) else {
        return false;
    };
    let Some(cred_parsed) = parse_web_url(credential_uri) else {
        return false;
    };
    if page_parsed.scheme != cred_parsed.scheme {
        return false;
    }

    if match_mode == 3 {
        return page_origin == cred_origin && page_parsed.pathname == cred_parsed.pathname;
    }
    if match_mode == 1 {
        return page_origin == cred_origin;
    }

    let Some(page_base) = get_base_domain(&page_parsed.hostname) else {
        return false;
    };
    let Some(cred_base) = get_base_domain(&cred_parsed.hostname) else {
        return false;
    };
    if is_loopback_host(&page_base)
        && page_parsed.effective_port_str() != cred_parsed.effective_port_str()
    {
        return false;
    }
    page_base == cred_base
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OriginMatchResult {
    pub matched: bool,
    pub matched_index: Option<usize>,
    pub matched_uri: Option<String>,
    pub target_origin: Option<String>,
    pub target_base_domain: Option<String>,
}

/// Evaluates whether any URI in `saved_uris` matches `target_url` under `match_mode`.
pub fn origin_match(saved_uris: &[String], target_url: &str, match_mode: u8) -> OriginMatchResult {
    let target_origin = normalize_allowed_origin(target_url);
    let target_base_domain = parse_web_url(target_url)
        .and_then(|p| get_base_domain(&p.hostname));

    if target_origin.is_none() {
        return OriginMatchResult {
            matched: false,
            matched_index: None,
            matched_uri: None,
            target_origin: None,
            target_base_domain,
        };
    }

    for (idx, uri) in saved_uris.iter().enumerate() {
        if is_origin_match(target_url, uri, match_mode) {
            return OriginMatchResult {
                matched: true,
                matched_index: Some(idx),
                matched_uri: Some(uri.clone()),
                target_origin,
                target_base_domain,
            };
        }
    }

    OriginMatchResult {
        matched: false,
        matched_index: None,
        matched_uri: None,
        target_origin,
        target_base_domain,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameContextInput {
    #[serde(default)]
    pub frame_id: u32,
    pub frame_url: String,
    #[serde(default)]
    pub top_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameContextVerdict {
    pub allowed: bool,
    pub reason: String,
    pub origin: Option<String>,
    pub base_domain: Option<String>,
}

/// Verifies a frame URL against its top-level tab URL (blocks cross-origin iframe theft).
pub fn verify_frame_context(input: &FrameContextInput) -> FrameContextVerdict {
    let Some(frame_origin) = normalize_allowed_origin(&input.frame_url) else {
        return FrameContextVerdict {
            allowed: false,
            reason: "disallowed_frame_origin".to_string(),
            origin: None,
            base_domain: None,
        };
    };
    let frame_base = parse_web_url(&frame_origin).and_then(|p| get_base_domain(&p.hostname));

    if input.frame_id == 0 {
        return FrameContextVerdict {
            allowed: true,
            reason: "top_frame".to_string(),
            origin: Some(frame_origin),
            base_domain: frame_base,
        };
    }

    let Some(top_origin) = normalize_allowed_origin(&input.top_url) else {
        return FrameContextVerdict {
            allowed: false,
            reason: "disallowed_top_origin".to_string(),
            origin: None,
            base_domain: None,
        };
    };

    if frame_origin == top_origin {
        return FrameContextVerdict {
            allowed: true,
            reason: "same_origin_iframe".to_string(),
            origin: Some(frame_origin),
            base_domain: frame_base,
        };
    }

    let top_base = parse_web_url(&top_origin).and_then(|p| get_base_domain(&p.hostname));
    if let (Some(fb), Some(tb)) = (&frame_base, &top_base) {
        if fb == tb {
            return FrameContextVerdict {
                allowed: true,
                reason: "same_site_iframe".to_string(),
                origin: Some(frame_origin),
                base_domain: frame_base,
            };
        }
    }

    FrameContextVerdict {
        allowed: false,
        reason: "cross_origin_iframe_blocked".to_string(),
        origin: None,
        base_domain: None,
    }
}
