import { initSiteI18n, onSiteLocaleChange, siteT } from "./i18n.js?v=20261213-7";

const APP_STORE_URL = "https://apps.apple.com/app/id6845828909";
const RELEASES_URL = "https://github.com/xiaolai/claviger/releases/latest";
const BADGE_IOS = {
  src: "/assets/badge-app-store.svg?v=20261213-7",
  altKey: "home.ctaIos",
  altFallback: "Download on the App Store",
  width: "120",
};
const BADGE_MAC = {
  src: "/assets/badge-mac-app-store.svg?v=20261213-7",
  altKey: "home.ctaMac",
  altFallback: "Download on the Mac App Store",
  width: "156",
};

const OS_DOWNLOADS = {
  macos: {
    ctaKey: "home.ctaMac",
    ctaFallback: "Download on the Mac App Store",
    href: APP_STORE_URL,
    badge: BADGE_MAC,
    noteKey: "home.noteMac",
    noteFallback:
      "macOS 14+ · Live on the Mac App Store (Apple Silicon & Universal) · Also Notarized .dmg & Homebrew Cask",
  },
  ios: {
    ctaKey: "home.ctaIos",
    ctaFallback: "Download on the App Store",
    href: APP_STORE_URL,
    badge: BADGE_IOS,
    noteKey: "home.noteIos",
    noteFallback: "iOS & iPadOS 17+ · Live on the App Store · Face ID, AutoFill & QuickType Passkeys",
  },
  android: {
    ctaKey: "home.ctaAndroid",
    ctaFallback: "Download Android APK",
    href: RELEASES_URL,
    badge: null,
    noteKey: "home.noteAndroid",
    noteFallback: "Android 9+ (Passkeys on 14+) · Jetpack Compose · Signed arm64-v8a APK",
  },
  windows: {
    ctaKey: "home.ctaWindows",
    ctaFallback: "Download for Windows (Win32)",
    href: RELEASES_URL,
    badge: null,
    noteKey: "home.noteWindows",
    noteFallback: "Windows 10/11 · Native Win32 C17 + shared Rust core",
  },
  linux: {
    ctaKey: "home.ctaLinux",
    ctaFallback: "Download for Linux (GTK4)",
    href: RELEASES_URL,
    badge: null,
    noteKey: "home.noteLinux",
    noteFallback: "Linux · Native GTK4 C17 + libsecret + shared Rust core",
  },
  default: {
    ctaKey: "home.ctaIos",
    ctaFallback: "Download on the App Store",
    href: APP_STORE_URL,
    badge: BADGE_IOS,
    noteKey: "home.noteDefault",
    noteFallback:
      "Live on the Apple App Store for macOS 14+ & iOS 17+ · Signed DMG, APK & Cosign bundles on GitHub Releases",
  },
};

const DEMO_ITEMS = [
  {
    name: "GitHub",
    sub: "alex.chen@claviger.dev · github.com",
    type: "login",
    totp: true,
    passkey: true,
    aliases: ["gh", "git", "github.com"],
  },
  {
    name: "Stripe",
    sub: "billing@claviger.dev · dashboard.stripe.com",
    type: "login",
    totp: true,
    passkey: false,
    aliases: ["payments", "billing"],
  },
  {
    name: "Cloudflare",
    sub: "ops@claviger.dev · dash.cloudflare.com",
    type: "login",
    totp: true,
    passkey: true,
    aliases: ["cf", "dns", "pages"],
  },
  {
    name: "Linear",
    sub: "alex@claviger.dev · linear.app",
    type: "login",
    totp: false,
    passkey: true,
    aliases: ["issues", "roadmap"],
  },
  {
    name: "AWS Production",
    nameKey: "home.omniItemAwsName",
    sub: "admin@claviger.dev · console.aws.amazon.com",
    type: "login",
    totp: true,
    passkey: false,
    aliases: ["amazon", "iam", "cloud"],
  },
  {
    name: "Figma",
    sub: "design@claviger.dev · figma.com",
    type: "login",
    totp: false,
    passkey: false,
    aliases: ["design", "ui"],
  },
  {
    name: "Production Deploy Key (Ed25519)",
    nameKey: "home.omniItemSshName",
    sub: "SSH Key · claviger-ssh-agent",
    subKey: "home.omniItemSshSub",
    type: "ssh",
    totp: false,
    passkey: false,
    aliases: ["ssh", "ed25519", "deploy"],
  },
  {
    name: "Vault Recovery Checklist",
    nameKey: "home.omniItemNoteName",
    sub: "Secure Note · Emergency Kit PDF",
    subKey: "home.omniItemNoteSub",
    type: "note",
    totp: false,
    passkey: false,
    aliases: ["recovery", "backup", "emergency"],
  },
];

function detectOS() {
  const ua = (navigator.userAgent || "").toLowerCase();
  const plat = (navigator.platform || "").toLowerCase();
  if (/iphone|ipad|ipod/.test(ua) || (plat === "macintel" && navigator.maxTouchPoints > 1)) {
    return "ios";
  }
  if (ua.includes("android")) return "android";
  if (ua.includes("mac") || plat.includes("mac")) return "macos";
  if (ua.includes("win") || plat.includes("win")) return "windows";
  if (ua.includes("linux") || plat.includes("linux")) return "linux";
  return "default";
}

function effectiveTheme() {
  const explicit = document.documentElement.dataset.theme;
  if (explicit === "light" || explicit === "dark") return explicit;
  return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
    ? "dark"
    : "light";
}

function updateThemeControls() {
  const theme = effectiveTheme();
  document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
    const labelEl = btn.querySelector("[data-theme-label]");
    if (labelEl) {
      labelEl.textContent =
        theme === "dark" ? siteT("theme.sumi", null, "Sumi") : siteT("theme.light", null, "Light");
    }
    btn.setAttribute("aria-pressed", theme === "dark" ? "true" : "false");
    btn.setAttribute(
      "aria-label",
      theme === "dark"
        ? siteT("theme.toLight", null, "Switch to Light theme")
        : siteT("theme.toDark", null, "Switch to Sumi dark theme")
    );
  });
}

function updateDownloadCTA() {
  const cta = document.getElementById("primaryDownloadBtn");
  const badgeImg = document.getElementById("primaryBadgeImg");
  const secondary = document.getElementById("secondaryDownloadBtn");
  const note = document.getElementById("primaryDownloadNote");
  if (!cta || !note) return;
  const info = OS_DOWNLOADS[detectOS()] || OS_DOWNLOADS.default;
  cta.setAttribute("href", info.href);
  if (info.badge && badgeImg) {
    cta.className = "app-store-badge";
    badgeImg.setAttribute("src", info.badge.src);
    badgeImg.setAttribute("alt", siteT(info.badge.altKey, null, info.badge.altFallback));
    badgeImg.setAttribute("width", info.badge.width);
    badgeImg.hidden = false;
  } else {
    cta.className = "btn btn-primary btn-badge-match";
    cta.textContent = siteT(info.ctaKey, null, info.ctaFallback);
  }
  if (secondary) {
    if (info.badge) {
      secondary.setAttribute("href", RELEASES_URL);
      secondary.textContent = siteT("home.githubReleases", null, "GitHub Releases");
    } else {
      secondary.setAttribute("href", APP_STORE_URL);
      secondary.textContent = siteT("home.appStoreCta", null, "App Store (macOS & iOS)");
    }
  }
  note.textContent = siteT(info.noteKey, null, info.noteFallback);
}

function damerauLevenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  if (Math.abs(m - n) > 2) return 3;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i += 1) dp[i][0] = i;
  for (let j = 0; j <= n; j += 1) dp[0][j] = j;
  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + cost);
      }
    }
  }
  return dp[m][n];
}

function localizedDemoName(item) {
  return item.nameKey ? siteT(item.nameKey, null, item.name) : item.name;
}

function localizedDemoSub(item) {
  return item.subKey ? siteT(item.subKey, null, item.sub) : item.sub;
}

function matchDemoItem(item, rawQuery) {
  const q = rawQuery.trim().toLowerCase();
  if (!q) {
    const emptyReason =
      item.type === "login"
        ? siteT("home.omniReasonVault", null, "vault")
        : item.type === "ssh"
          ? siteT("home.omniReasonSsh", null, "SSH")
          : siteT("home.omniReasonNote", null, "note");
    return { matched: true, reason: emptyReason };
  }

  const tokens = q.split(/\s+/).filter(Boolean);
  const reasons = [];
  const locNameLow = localizedDemoName(item).toLowerCase();
  const locSubLow = localizedDemoSub(item).toLowerCase();

  for (const tok of tokens) {
    if (tok.startsWith("type:")) {
      const want = tok.slice(5);
      if (item.type !== want) return { matched: false, reason: "" };
      reasons.push(`type:${want}`);
      continue;
    }
    if (tok === "has:totp") {
      if (!item.totp) return { matched: false, reason: "" };
      reasons.push("has:totp");
      continue;
    }
    if (tok === "has:passkey") {
      if (!item.passkey) return { matched: false, reason: "" };
      reasons.push("has:passkey");
      continue;
    }

    const nameLow = item.name.toLowerCase();
    const subLow = item.sub.toLowerCase();
    if (nameLow.includes(tok) || subLow.includes(tok) || locNameLow.includes(tok) || locSubLow.includes(tok)) {
      reasons.push(siteT("home.omniReasonDirect", null, "direct"));
      continue;
    }
    if (item.aliases.some((a) => a.startsWith(tok) || a.includes(tok))) {
      reasons.push(siteT("home.omniReasonAlias", null, "alias"));
      continue;
    }
    const words = nameLow.split(/[\s().-]+/).filter((w) => w.length >= 3);
    const fuzzy = tok.length >= 3 && words.some((w) => damerauLevenshtein(tok, w) <= 1);
    if (fuzzy) {
      reasons.push(siteT("home.omniReasonTypo", null, "typo ≤1"));
      continue;
    }
    return { matched: false, reason: "" };
  }

  return { matched: true, reason: reasons.join(" · ") || siteT("home.omniReasonMatch", null, "match") };
}

function renderOmniSearch() {
  const input = document.getElementById("omniSearchInput");
  const list = document.getElementById("omniSearchResults");
  const status = document.getElementById("omniSearchStatus");
  if (!input || !list || !status) return;

  const query = input.value;
  const matches = [];
  for (const item of DEMO_ITEMS) {
    const res = matchDemoItem(item, query);
    if (res.matched) matches.push({ item, reason: res.reason });
  }

  document.querySelectorAll("[data-demo-query]").forEach((chip) => {
    const active = chip.getAttribute("data-demo-query") === query.trim();
    chip.setAttribute("aria-pressed", active ? "true" : "false");
  });

  if (matches.length === 0) {
    status.textContent = siteT(
      "home.omniEmpty",
      null,
      "No matching demo entries. Try gihub, clodflare, has:passkey, or type:login has:totp."
    );
  } else {
    status.textContent = siteT(
      "home.omniStatus",
      { matched: matches.length, total: DEMO_ITEMS.length },
      `${matches.length} of ${DEMO_ITEMS.length} synthetic demo items matched locally`
    );
  }

  list.textContent = "";
  for (const { item, reason } of matches.slice(0, 5)) {
    const li = document.createElement("li");
    li.className = "search-result-row";

    const main = document.createElement("div");
    main.className = "result-main";

    const title = document.createElement("span");
    title.className = "result-title";
    title.textContent = localizedDemoName(item);

    const sub = document.createElement("span");
    sub.className = "result-sub";
    if (!item.subKey) sub.dir = "ltr";
    sub.textContent = localizedDemoSub(item);

    main.append(title, sub);

    const badge = document.createElement("span");
    badge.className = "result-reason";
    badge.textContent = reason;

    li.append(main, badge);
    list.append(li);
  }
}

function wireControls() {
  document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const next = effectiveTheme() === "dark" ? "light" : "dark";
      document.documentElement.dataset.theme = next;
      try {
        window.localStorage.setItem("claviger-theme", next);
      } catch {
        // Ignore storage restriction
      }
      updateThemeControls();
    });
  });

  const searchInput = document.getElementById("omniSearchInput");
  if (searchInput) {
    searchInput.addEventListener("input", () => renderOmniSearch());
  }

  document.querySelectorAll("[data-demo-query]").forEach((chip) => {
    chip.addEventListener("click", () => {
      if (!searchInput) return;
      searchInput.value = chip.getAttribute("data-demo-query") || "";
      renderOmniSearch();
    });
  });

  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const el = targetId ? document.getElementById(targetId) : null;
      const text = el ? el.textContent.trim() : "";
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = siteT("action.copied", null, "Copied");
        window.setTimeout(() => {
          btn.textContent = siteT("action.copy", null, "Copy");
        }, 1600);
      } catch {
        // Clipboard unavailable in restricted context
      }
    });
  });
}

function trackInputModality() {
  const htmlEl = document.documentElement;
  if (!htmlEl) return;

  document.addEventListener(
    "pointerdown",
    () => {
      if (htmlEl.dataset.tbInputModality !== "pointer") {
        htmlEl.dataset.tbInputModality = "pointer";
      }
    },
    { capture: true, passive: true }
  );

  document.addEventListener(
    "keydown",
    (e) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const key = e.key;
      if (key === "Tab" || key === "Escape" || key.startsWith("Arrow") || key === "Enter") {
        if (htmlEl.dataset.tbInputModality !== "keyboard") {
          htmlEl.dataset.tbInputModality = "keyboard";
        }
      }
    },
    { capture: true }
  );
}

onSiteLocaleChange(() => {
  updateThemeControls();
  updateDownloadCTA();
  renderOmniSearch();
});

trackInputModality();
wireControls();
updateThemeControls();
updateDownloadCTA();
renderOmniSearch();
initSiteI18n().then(() => {
  updateThemeControls();
  updateDownloadCTA();
  renderOmniSearch();
});
