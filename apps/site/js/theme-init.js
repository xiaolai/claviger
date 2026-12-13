(() => {
  const root = document.documentElement;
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

    const rawLang =
      params.get("lang") ||
      window.localStorage.getItem("claviger.site.locale") ||
      (typeof navigator !== "undefined" ? navigator.language : "en") ||
      "en";
    const lower = String(rawLang).trim().replace(/_/g, "-").toLowerCase();
    const base = lower.split("-")[0];
    if (base === "ar" || base === "he" || base === "iw") {
      root.dir = "rtl";
      root.lang = base === "iw" ? "he" : base;
    } else {
      root.dir = "ltr";
    }
  } catch {
    // Ignore storage restrictions
  }
})();
