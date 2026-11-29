export type Theme = "system" | "light" | "dark";

const storageKey = "faultline-theme";

/** Applies the theme to <html> and remembers it so the next page load
 *  (incl. the login page) starts in the right scheme before /me returns. */
export function applyTheme(theme: Theme) {
  if (theme === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = theme;
  try {
    localStorage.setItem(storageKey, theme);
  } catch {
    // storage blocked: the profile setting still applies after login
  }
}

export function storedTheme(): Theme {
  try {
    const t = localStorage.getItem(storageKey);
    if (t === "light" || t === "dark") return t;
  } catch {
    // ignore
  }
  return "system";
}
