import { useState } from "react";

type Theme = "dark" | "light";
const key = "kvguard-theme";

const stored = (): Theme => {
  try {
    return localStorage.getItem(key) === "light" ? "light" : "dark";
  } catch {
    return "dark"; // the browser refuses storage
  }
};

/** Azrty consoles are dark unless the user chose otherwise. Call before the first render. */
export function applyTheme(theme = stored()) {
  document.documentElement.dataset.theme = theme;
  try {
    localStorage.setItem("nexora-theme", theme); // the screens of the DNS filter follow it
  } catch {
    // They show the theme of the system then.
  }
}

export function useTheme() {
  const [theme, setTheme] = useState(stored);
  const toggle = () => {
    const next = theme === "dark" ? "light" : "dark";
    applyTheme(next);
    setTheme(next);
    try {
      localStorage.setItem(key, next);
    } catch {
      // It lasts until the page is loaded again.
    }
  };
  return { theme, toggle };
}
