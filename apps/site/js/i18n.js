export const SITE_ASSET_VERSION = "20261213-5";
export const SITE_LOCALE_STORAGE_KEY = "claviger.site.locale";

export const SITE_SUPPORTED_LOCALES = Object.freeze([
  "en",
  "zh-Hans",
  "zh-Hant",
  "ja",
  "ko",
  "de",
  "fr",
  "es",
  "pt-BR",
  "it",
  "ru",
  "nl",
  "pl",
  "tr",
  "uk",
  "vi",
  "id",
  "th",
  "hi",
  "sv",
  "ar",
  "he",
]);

export const SITE_RTL_LOCALES = Object.freeze(new Set(["ar", "he"]));

export const SITE_LOCALE_LABELS = Object.freeze({
  en: "English",
  "zh-Hans": "简体中文",
  "zh-Hant": "繁體中文",
  ja: "日本語",
  ko: "한국어",
  de: "Deutsch",
  fr: "Français",
  es: "Español",
  "pt-BR": "Português (Brasil)",
  it: "Italiano",
  ru: "Русский",
  nl: "Nederlands",
  pl: "Polski",
  tr: "Türkçe",
  uk: "Українська",
  vi: "Tiếng Việt",
  id: "Bahasa Indonesia",
  th: "ไทย",
  hi: "हिन्दी",
  sv: "Svenska",
  ar: "العربية",
  he: "עברית",
});

const catalogCache = new Map();
const listeners = new Set();
let activeLocale = "en";

export function normalizeSiteLocale(raw) {
  if (!raw || typeof raw !== "string") return "en";
  const cleaned = raw.trim().replace(/_/g, "-");
  if (!cleaned) return "en";
  const lower = cleaned.toLowerCase();
  if (lower === "zh-hans" || lower === "zh-cn" || lower === "zh-sg" || lower.startsWith("zh-hans-")) {
    return "zh-Hans";
  }
  if (
    lower === "zh-hant" ||
    lower === "zh-tw" ||
    lower === "zh-hk" ||
    lower === "zh-mo" ||
    lower.startsWith("zh-hant-")
  ) {
    return "zh-Hant";
  }
  if (lower === "zh") return "zh-Hans";
  if (lower === "pt" || lower === "pt-br" || lower.startsWith("pt-")) return "pt-BR";
  const base = lower.split("-")[0];
  if (base === "in") return "id";
  if (base === "iw") return "he";
  if (SITE_SUPPORTED_LOCALES.includes(base)) return base;
  return "en";
}

export function isSiteRtlLocale(code) {
  return SITE_RTL_LOCALES.has(normalizeSiteLocale(code));
}

export function detectInitialSiteLocale() {
  try {
    if (typeof window !== "undefined") {
      const params = new URLSearchParams(window.location.search);
      const qLang = params.get("lang");
      if (qLang) return normalizeSiteLocale(qLang);
      const saved = window.localStorage.getItem(SITE_LOCALE_STORAGE_KEY);
      if (saved && SITE_SUPPORTED_LOCALES.includes(saved)) return saved;
    }
  } catch {
    // Ignore storage access errors
  }
  if (typeof navigator !== "undefined") {
    const langs =
      Array.isArray(navigator.languages) && navigator.languages.length
        ? navigator.languages
        : [navigator.language || "en"];
    for (const cand of langs) {
      const norm = normalizeSiteLocale(cand);
      if (norm !== "en" || String(cand).toLowerCase().startsWith("en")) {
        return norm;
      }
    }
  }
  return "en";
}

async function loadLocaleCatalog(code) {
  const norm = normalizeSiteLocale(code);
  if (catalogCache.has(norm)) return catalogCache.get(norm);
  try {
    const mod = await import(`./locales/${norm}.js?v=${SITE_ASSET_VERSION}`);
    const data = mod?.default || {};
    catalogCache.set(norm, data);
    return data;
  } catch {
    return null;
  }
}

export function getSiteLocale() {
  return activeLocale;
}

export function siteT(key, params = null, fallback = "") {
  const activeCat = catalogCache.get(activeLocale) || {};
  const enCat = catalogCache.get("en") || {};
  let text =
    typeof activeCat[key] === "string"
      ? activeCat[key]
      : typeof enCat[key] === "string"
        ? enCat[key]
        : fallback || key;
  if (params && typeof params === "object") {
    for (const [k, v] of Object.entries(params)) {
      text = text.replaceAll(`{${k}}`, String(v));
    }
  }
  return text;
}

export function applySiteTranslations(root = typeof document !== "undefined" ? document : null) {
  if (!root) return;
  if (typeof document !== "undefined" && document.documentElement) {
    document.documentElement.lang = activeLocale;
    document.documentElement.dir = isSiteRtlLocale(activeLocale) ? "rtl" : "ltr";
  }

  const titleEl = root.querySelector("title[data-i18n]");
  if (titleEl) {
    const key = titleEl.getAttribute("data-i18n");
    if (key) {
      const val = siteT(key, null, titleEl.textContent || "");
      if (val) document.title = val;
    }
  }

  root.querySelectorAll("[data-i18n]").forEach((el) => {
    if (el.tagName === "TITLE") return;
    const key = el.getAttribute("data-i18n");
    if (!key) return;
    const val = siteT(key, null, el.textContent || "");
    if (val) el.textContent = val;
  });

  root.querySelectorAll("[data-i18n-aria]").forEach((el) => {
    const key = el.getAttribute("data-i18n-aria");
    if (!key) return;
    const val = siteT(key, null, el.getAttribute("aria-label") || "");
    if (val) el.setAttribute("aria-label", val);
  });

  root.querySelectorAll("[data-i18n-title]").forEach((el) => {
    const key = el.getAttribute("data-i18n-title");
    if (!key) return;
    const val = siteT(key, null, el.getAttribute("title") || "");
    if (val) el.setAttribute("title", val);
  });

  root.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    const key = el.getAttribute("data-i18n-placeholder");
    if (!key) return;
    const val = siteT(key, null, el.getAttribute("placeholder") || "");
    if (val) el.setAttribute("placeholder", val);
  });

  root.querySelectorAll("[data-lang-select]").forEach((sel) => {
    if (sel.value !== activeLocale) sel.value = activeLocale;
  });
}

export function populateSiteLanguageSelects(root = typeof document !== "undefined" ? document : null) {
  if (!root) return;
  root.querySelectorAll("[data-lang-select]").forEach((sel) => {
    if (sel.options.length === 0) {
      for (const code of SITE_SUPPORTED_LOCALES) {
        const opt = document.createElement("option");
        opt.value = code;
        opt.textContent = SITE_LOCALE_LABELS[code];
        sel.append(opt);
      }
    }
    sel.value = activeLocale;
    if (!sel.dataset.i18nBound) {
      sel.dataset.i18nBound = "1";
      sel.addEventListener("change", () => {
        setSiteLocale(sel.value, true);
      });
    }
  });
}

export function onSiteLocaleChange(fn) {
  if (typeof fn === "function") listeners.add(fn);
  return () => listeners.delete(fn);
}

export async function setSiteLocale(code, persist = true) {
  const target = normalizeSiteLocale(code);
  if (persist) {
    try {
      if (typeof window !== "undefined") {
        window.localStorage.setItem(SITE_LOCALE_STORAGE_KEY, target);
      }
    } catch {
      // Ignore storage access errors
    }
  }
  await loadLocaleCatalog("en");
  if (target !== "en") {
    const loaded = await loadLocaleCatalog(target);
    activeLocale = loaded ? target : "en";
  } else {
    activeLocale = "en";
  }
  applySiteTranslations();
  for (const fn of listeners) {
    try {
      fn(activeLocale);
    } catch {
      // Isolate listener errors
    }
  }
  return activeLocale;
}

export async function initSiteI18n() {
  const initial = detectInitialSiteLocale();
  populateSiteLanguageSelects();
  if (initial === "en") {
    activeLocale = "en";
    if (typeof document !== "undefined" && document.documentElement) {
      document.documentElement.lang = "en";
      document.documentElement.dir = "ltr";
    }
    // Load English catalog in background for dynamic strings & instant switching back
    await loadLocaleCatalog("en");
    populateSiteLanguageSelects();
    return activeLocale;
  }
  await setSiteLocale(initial, false);
  populateSiteLanguageSelects();
  return activeLocale;
}
