(() => {
  const root = document.documentElement;
  const SUPPORTED = new Set([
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

  function normalize(raw) {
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
    if (SUPPORTED.has(base)) return base;
    return "en";
  }

  try {
    const params = new URLSearchParams(window.location.search);
    const paramTheme = params.get("theme");
    const savedTheme =
      paramTheme === "light" || paramTheme === "dark"
        ? paramTheme
        : window.localStorage.getItem("claviger-theme");
    if (savedTheme === "light" || savedTheme === "dark") {
      root.dataset.theme = savedTheme;
    }

    let locale = "en";
    const qLang = params.get("lang");
    if (qLang) {
      locale = normalize(qLang);
    } else {
      const saved = window.localStorage.getItem("claviger.site.locale");
      if (saved && SUPPORTED.has(saved)) {
        locale = saved;
      } else if (typeof navigator !== "undefined") {
        const langs =
          Array.isArray(navigator.languages) && navigator.languages.length
            ? navigator.languages
            : [navigator.language || "en"];
        for (const cand of langs) {
          const norm = normalize(cand);
          if (norm !== "en" || String(cand).toLowerCase().startsWith("en")) {
            locale = norm;
            break;
          }
        }
      }
    }

    root.lang = locale;
    root.dir = locale === "ar" || locale === "he" ? "rtl" : "ltr";
    if (locale !== "en") {
      root.dataset.i18nPending = "1";
    }
  } catch {
    // Ignore storage restrictions
  }
})();
