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
  } catch {
    // Ignore storage restrictions
  }
})();
