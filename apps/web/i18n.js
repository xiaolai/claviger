export const SUPPORTED_LOCALES = Object.freeze([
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

export const RTL_LOCALES = Object.freeze(new Set(["ar", "he"]));

export const LOCALE_LABELS = Object.freeze({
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

export function isRtlLocale(code) {
  return RTL_LOCALES.has(normalizeLocale(code));
}

const STORAGE_KEY = "claviger-web-locale";
const loadedCatalogs = new Map();
let activeLocale = "en";
let preferredLocale = "system";

export function normalizeLocale(raw) {
  if (!raw || typeof raw !== "string") return "en";
  const cleaned = raw.trim().replace(/_/g, "-");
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
  if (lower === "pt" || lower === "pt-br" || lower.startsWith("pt-")) {
    return "pt-BR";
  }
  const base = lower.split("-")[0];
  if (base === "in") return "id";
  if (base === "iw") return "he";
  if (SUPPORTED_LOCALES.includes(base)) return base;
  return "en";
}

export function detectSystemLocale() {
  if (typeof navigator === "undefined") return "en";
  const langs = Array.isArray(navigator.languages) && navigator.languages.length
    ? navigator.languages
    : [navigator.language || "en"];
  for (const cand of langs) {
    const norm = normalizeLocale(cand);
    if (norm !== "en" || String(cand).toLowerCase().startsWith("en")) return norm;
  }
  return "en";
}

export function getPreferredLocale() {
  try {
    const saved = typeof localStorage !== "undefined" ? localStorage.getItem(STORAGE_KEY) : null;
    if (saved && SUPPORTED_LOCALES.includes(saved)) return saved;
  } catch {
    // Ignore storage access restrictions
  }
  return "system";
}

export function getLocale() {
  return activeLocale;
}

async function fetchCatalog(code) {
  if (loadedCatalogs.has(code)) return loadedCatalogs.get(code);
  try {
    const res = await fetch(`./locales/${code}.json`, { credentials: "same-origin" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    loadedCatalogs.set(code, data);
    return data;
  } catch {
    return null;
  }
}

export function t(key, params = null) {
  const catalog = loadedCatalogs.get(activeLocale) || loadedCatalogs.get("en") || {};
  const fallback = loadedCatalogs.get("en") || {};
  let text = typeof catalog[key] === "string" ? catalog[key] : (typeof fallback[key] === "string" ? fallback[key] : key);
  if (params && typeof params === "object") {
    for (const [k, v] of Object.entries(params)) {
      text = text.replaceAll(`{${k}}`, String(v));
    }
  }
  return text;
}

export function applyTranslations(root = typeof document !== "undefined" ? document : null) {
  if (!root) return;
  if (typeof document !== "undefined" && document.documentElement) {
    document.documentElement.lang = activeLocale;
    document.documentElement.dir = isRtlLocale(activeLocale) ? "rtl" : "ltr";
  }
  root.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (!key) return;
    const val = t(key);
    if (val !== key) el.textContent = val;
  });
  root.querySelectorAll("[data-i18n-title]").forEach((el) => {
    const key = el.getAttribute("data-i18n-title");
    if (!key) return;
    const val = t(key);
    if (val !== key) el.setAttribute("title", val);
  });
  root.querySelectorAll("[data-i18n-aria-label]").forEach((el) => {
    const key = el.getAttribute("data-i18n-aria-label");
    if (!key) return;
    const val = t(key);
    if (val !== key) el.setAttribute("aria-label", val);
  });
  root.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    const key = el.getAttribute("data-i18n-placeholder");
    if (!key) return;
    const val = t(key);
    if (val !== key) el.setAttribute("placeholder", val);
  });
}

export function populateLanguageSelect(selectEl) {
  if (!selectEl) return;
  selectEl.replaceChildren();
  const sysOpt = document.createElement("option");
  sysOpt.value = "system";
  sysOpt.textContent = t("header.languageSystem");
  selectEl.append(sysOpt);
  for (const code of SUPPORTED_LOCALES) {
    const opt = document.createElement("option");
    opt.value = code;
    opt.textContent = LOCALE_LABELS[code];
    selectEl.append(opt);
  }
  selectEl.value = preferredLocale;
}

export async function setLocale(pref) {
  preferredLocale = SUPPORTED_LOCALES.includes(pref) ? pref : "system";
  try {
    if (typeof localStorage !== "undefined") {
      if (preferredLocale === "system") localStorage.removeItem(STORAGE_KEY);
      else localStorage.setItem(STORAGE_KEY, preferredLocale);
    }
  } catch {
    // Ignore storage access restrictions
  }
  const target = preferredLocale === "system" ? detectSystemLocale() : preferredLocale;
  await fetchCatalog("en");
  if (target !== "en") await fetchCatalog(target);
  activeLocale = loadedCatalogs.has(target) ? target : "en";
  applyTranslations();
  return activeLocale;
}

export async function initI18n() {
  preferredLocale = getPreferredLocale();
  const target = preferredLocale === "system" ? detectSystemLocale() : preferredLocale;
  await fetchCatalog("en");
  if (target !== "en") await fetchCatalog(target);
  activeLocale = loadedCatalogs.has(target) ? target : "en";
  applyTranslations();
  return activeLocale;
}
