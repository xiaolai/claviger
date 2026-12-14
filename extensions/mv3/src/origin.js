/**
 * Claviger MV3 Extension — Anti-Phishing Origin, eTLD+1 & Frame Verification
 */

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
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
]);

const THREE_PART_PUBLIC_SUFFIXES = new Set([
  "s3.amazonaws.com",
  "cloudapp.azure.com",
]);

const GENERIC_CC_SLDS = new Set([
  "co", "com", "org", "net", "gov", "govt", "edu", "ac", "mil",
  "go", "or", "ne", "ed", "gr", "lg", "sch", "nhs", "police", "mod",
  "int", "info", "biz", "nom", "pro", "ltd", "plc",
]);

const US_STATE_3LABEL_PREFIXES = new Set([
  "k12", "lib", "cc", "tec", "state", "gen", "dst", "cog", "mus",
]);

const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export function isLoopbackHost(hostname) {
  const host = (hostname || "").toLowerCase();
  return host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host === "::1";
}

/**
 * Normalize an eligible web origin. Allows HTTPS origins and local dev loopback.
 * Rejects http:// on public hosts, javascript:, data:, file:, chrome:, etc.
 */
export function normalizeAllowedOrigin(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) return null;
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }
  if (parsed.username || parsed.password) {
    // Reject userinfo phishing URLs like https://google.com@evil.example
    return null;
  }
  if (parsed.protocol === "https:") {
    return parsed.origin.toLowerCase();
  }
  if (parsed.protocol === "http:" && isLoopbackHost(parsed.hostname)) {
    return parsed.origin.toLowerCase();
  }
  return null;
}

/** Strip query string and fragment before storing or displaying a login URL. */
export function stripUrlQueryAndFragment(rawUrl) {
  const origin = normalizeAllowedOrigin(rawUrl);
  if (!origin) return null;
  const parsed = new URL(rawUrl);
  return `${origin}${parsed.pathname || "/"}`;
}

/** Extract eTLD+1 base domain for safe subdomain grouping (while isolating public suffixes). */
export function getBaseDomain(hostname) {
  const host = (hostname || "").toLowerCase().replace(/\.$/, "");
  if (!host) return null;
  if (isLoopbackHost(host) || IPV4_RE.test(host) || host.includes(":")) {
    return host;
  }
  const labels = host.split(".").filter(Boolean);
  if (labels.length < 2) return host;
  const tld = labels[labels.length - 1];
  const sld = labels[labels.length - 2];
  // 3-label US public suffixes such as k12.ca.us and lib.ca.us (do not collapse to ca.us)
  if (
    labels.length >= 3 &&
    tld === "us" &&
    sld.length === 2 &&
    US_STATE_3LABEL_PREFIXES.has(labels[labels.length - 3])
  ) {
    return labels.length >= 4 ? labels.slice(-4).join(".") : null;
  }
  const lastTwo = labels.slice(-2).join(".");
  // Cloud multi-tenant hosting suffixes: require exact host match (return null) so distinct
  // regional or numbered-tier tenants never share a base domain.
  const DUAL_USE_TENANT_DOMAINS = new Set([
    "auth0.com", "wordpress.com", "sharepoint.com", "tumblr.com",
    "substack.com", "medium.com", "squarespace.com", "zendesk.com",
    "force.com", "okta.com", "onelogin.com",
  ]);
  if (
    lastTwo === "amazonaws.com" ||
    lastTwo === "azurestaticapps.net" ||
    lastTwo === "azurewebsites.net" ||
    lastTwo === "azureedge.net" ||
    lastTwo === "azurecontainerapps.io" ||
    lastTwo === "azurefd.net" ||
    lastTwo === "trafficmanager.net" ||
    lastTwo === "windows.net" ||
    lastTwo === "run.app" ||
    lastTwo === "googleapis.com" ||
    lastTwo === "googleusercontent.com" ||
    lastTwo === "cloudflarestorage.com" ||
    lastTwo === "myshopify.com" ||
    lastTwo === "codeberg.page" ||
    lastTwo === "bubbleapps.io" ||
    lastTwo === "fly.dev" ||
    lastTwo === "onrender.com" ||
    lastTwo === "deno.dev" ||
    lastTwo === "r2.dev" ||
    lastTwo === "railway.app" ||
    lastTwo === "replit.dev" ||
    lastTwo === "glitch.me" ||
    lastTwo === "surge.sh" ||
    lastTwo === "itch.io" ||
    lastTwo === "b-cdn.net" ||
    lastTwo === "pythonanywhere.com" ||
    lastTwo === "eu.org" ||
    (DUAL_USE_TENANT_DOMAINS.has(lastTwo) && labels.length >= 3) ||
    (labels.length >= 3 && labels.slice(-3).join(".") === "cloudapp.azure.com")
  ) {
    return null;
  }
  if (labels.length >= 3) {
    const lastThree = labels.slice(-3).join(".");
    if (THREE_PART_PUBLIC_SUFFIXES.has(lastThree)) {
      return labels.length >= 4 ? labels.slice(-4).join(".") : null;
    }
  }
  const isMultiPartPublicSuffix =
    MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo) ||
    (tld.length === 2 && GENERIC_CC_SLDS.has(sld));
  if (isMultiPartPublicSuffix) {
    return labels.length >= 3 ? labels.slice(-3).join(".") : null;
  }
  return lastTwo;
}

/**
 * Anti-phishing match between a page URL and a stored credential URI.
 * Match modes: 0/null = base domain (eTLD+1), 1 = host+port, 3 = exact origin+path.
 */
export function isOriginMatch(pageUrl, credentialUri, matchMode = 0) {
  const pageOrigin = normalizeAllowedOrigin(pageUrl);
  const credOrigin = normalizeAllowedOrigin(credentialUri);
  if (!pageOrigin || !credOrigin) return false;

  const pageParsed = new URL(pageUrl);
  const credParsed = new URL(credentialUri);
  if (pageParsed.protocol !== credParsed.protocol) return false;

  if (matchMode === 3) {
    return (
      pageOrigin === credOrigin &&
      (pageParsed.pathname || "/") === (credParsed.pathname || "/")
    );
  }
  if (matchMode === 1) {
    return pageOrigin === credOrigin;
  }
  // Default (0): eTLD+1 base domain match (same scheme, exact port if non-default on loopback)
  const pageBase = getBaseDomain(pageParsed.hostname);
  const credBase = getBaseDomain(credParsed.hostname);
  if (!pageBase || !credBase) return false;
  if (isLoopbackHost(pageBase) && pageParsed.port !== credParsed.port) return false;
  return pageBase === credBase;
}

/**
 * Verify a content script frame against its top-level tab URL.
 * Top frame (frameId === 0) must match allowed origin.
 * Subframes are permitted ONLY if same-origin or same eTLD+1 base domain (blocks cross-origin iframe theft).
 */
export function verifyFrameContext({ frameId = 0, frameUrl, topUrl }) {
  const frameOrigin = normalizeAllowedOrigin(frameUrl);
  if (!frameOrigin) {
    return { allowed: false, reason: "disallowed_frame_origin", origin: null, baseDomain: null };
  }
  const frameHost = new URL(frameOrigin).hostname;
  const frameBase = getBaseDomain(frameHost);
  if (frameId === 0) {
    return { allowed: true, reason: "top_frame", origin: frameOrigin, baseDomain: frameBase };
  }
  const topOrigin = normalizeAllowedOrigin(topUrl);
  if (!topOrigin) {
    return { allowed: false, reason: "disallowed_top_origin", origin: null, baseDomain: null };
  }
  if (frameOrigin === topOrigin) {
    return { allowed: true, reason: "same_origin_iframe", origin: frameOrigin, baseDomain: frameBase };
  }
  const topBase = getBaseDomain(new URL(topOrigin).hostname);
  if (frameBase && topBase && frameBase === topBase) {
    return { allowed: true, reason: "same_site_iframe", origin: frameOrigin, baseDomain: frameBase };
  }
  return { allowed: false, reason: "cross_origin_iframe_blocked", origin: null, baseDomain: null };
}
