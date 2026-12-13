/**
 * Claviger MV3 Extension i18n helper (chrome.i18n + optional storage override).
 * Compatible with both ES module (popup.js) and bundled classic IIFE (content.js).
 */

export const MV3_SUPPORTED_LOCALES = [
  "en", "zh_CN", "zh_TW", "ja", "ko", "de", "fr", "es",
  "pt_BR", "it", "ru", "nl", "pl", "tr", "uk", "vi",
  "id", "th", "hi", "sv", "ar", "he",
];

export const MV3_RTL_LOCALES = new Set(["ar", "he"]);

export const MV3_LOCALE_LABELS = {
  en: "English",
  zh_CN: "简体中文",
  zh_TW: "繁體中文",
  ja: "日本語",
  ko: "한국어",
  de: "Deutsch",
  fr: "Français",
  es: "Español",
  pt_BR: "Português (Brasil)",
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
};

export function isMv3RtlLocale(code) {
  if (!code || typeof code !== "string") return false;
  const base = code.trim().replace(/_/g, "-").toLowerCase().split("-")[0];
  return MV3_RTL_LOCALES.has(base === "iw" ? "he" : base);
}

export function getActiveMv3Locale() {
  if (mv3OverrideCode && mv3OverrideCode !== "system") return mv3OverrideCode;
  try {
    const uiLang = globalThis.chrome?.i18n?.getUILanguage?.();
    if (uiLang) return uiLang;
  } catch {
    // Ignore outside extension context
  }
  return (typeof navigator !== "undefined" && navigator.language) ? navigator.language : "en";
}

const MV3_LOCALE_STORAGE_KEY = "claviger_mv3_locale";
let mv3OverrideCatalog = null;
let mv3OverrideCode = "system";

export function mv3T(key, substitutions, fallback = "") {
  if (mv3OverrideCatalog && mv3OverrideCatalog[key]?.message) {
    let msg = mv3OverrideCatalog[key].message;
    const subs = Array.isArray(substitutions)
      ? substitutions
      : (substitutions !== undefined && substitutions !== null ? [String(substitutions)] : []);
    const phs = mv3OverrideCatalog[key].placeholders || {};
    for (const [phName, phDef] of Object.entries(phs)) {
      const idx = Number(String(phDef.content || "").replace(/^\$/, "")) - 1;
      if (idx >= 0 && idx < subs.length) {
        msg = msg.replace(new RegExp(`\\$${phName}\\$`, "gi"), String(subs[idx]));
      }
    }
    return msg;
  }
  try {
    const i18nApi = globalThis.chrome?.i18n;
    if (typeof i18nApi?.getMessage === "function") {
      const msg = i18nApi.getMessage(key, substitutions);
      if (msg) return msg;
    }
  } catch {
    // Ignore chrome.i18n errors outside extension context
  }
  return fallback || key;
}

export function applyMv3I18n(root = typeof document !== "undefined" ? document : null) {
  if (!root || typeof root.querySelectorAll !== "function") return;
  if (typeof document !== "undefined" && document.documentElement) {
    const active = getActiveMv3Locale();
    document.documentElement.lang = active.replace(/_/g, "-");
    document.documentElement.dir = isMv3RtlLocale(active) ? "rtl" : "ltr";
  }
  root.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (!key) return;
    const val = mv3T(key, undefined, el.textContent || "");
    if (val) el.textContent = val;
  });
  root.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    const key = el.getAttribute("data-i18n-placeholder");
    if (!key) return;
    const val = mv3T(key, undefined, el.getAttribute("placeholder") || "");
    if (val) el.setAttribute("placeholder", val);
  });
  root.querySelectorAll("[data-i18n-title]").forEach((el) => {
    const key = el.getAttribute("data-i18n-title");
    if (!key) return;
    const val = mv3T(key, undefined, el.getAttribute("title") || "");
    if (val) el.setAttribute("title", val);
  });
  root.querySelectorAll("[data-i18n-aria-label]").forEach((el) => {
    const key = el.getAttribute("data-i18n-aria-label");
    if (!key) return;
    const val = mv3T(key, undefined, el.getAttribute("aria-label") || "");
    if (val) el.setAttribute("aria-label", val);
  });
}

export async function loadMv3LocaleOverride(code) {
  if (!code || code === "system" || !MV3_SUPPORTED_LOCALES.includes(code)) {
    mv3OverrideCatalog = null;
    mv3OverrideCode = "system";
    return "system";
  }
  try {
    const url = globalThis.chrome?.runtime?.getURL?.(`_locales/${code}/messages.json`);
    if (url && typeof fetch === "function") {
      const res = await fetch(url);
      if (res.ok) {
        mv3OverrideCatalog = await res.json();
        mv3OverrideCode = code;
        return code;
      }
    }
  } catch {
    // Fall back to chrome.i18n
  }
  mv3OverrideCatalog = null;
  mv3OverrideCode = "system";
  return "system";
}

export async function initMv3I18n() {
  try {
    const store = globalThis.chrome?.storage?.local;
    if (store && typeof store.get === "function") {
      const data = await store.get(MV3_LOCALE_STORAGE_KEY);
      const saved = data?.[MV3_LOCALE_STORAGE_KEY];
      if (saved && MV3_SUPPORTED_LOCALES.includes(saved)) {
        await loadMv3LocaleOverride(saved);
      }
    }
  } catch {
    // Ignore storage read error
  }
  applyMv3I18n();
  return mv3OverrideCode;
}
