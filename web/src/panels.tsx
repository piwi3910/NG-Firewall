import { useCallback, useEffect, useMemo, useState } from "react";

/** The assistant or the terminal, which lie over the page. Minimized, one keeps its text and connection. */
export interface Panel {
  state: "closed" | "open" | "minimized";
  shown: boolean;
  open: () => void;
  minimize: () => void;
  close: () => void;
  toggle: () => void;
}

export function usePanel(): Panel {
  const [state, setState] = useState<Panel["state"]>("closed");
  const open = useCallback(() => setState("open"), []);
  const minimize = useCallback(() => setState((s) => (s === "open" ? "minimized" : s)), []);
  const close = useCallback(() => setState("closed"), []);
  const toggle = useCallback(() => setState((s) => (s === "open" ? "minimized" : "open")), []);
  return useMemo(() => ({ state, shown: state === "open", open, minimize, close, toggle }), [state, open, minimize, close, toggle]);
}

/**
 * Minimizes the panels on a click on the page or in a dialog. The menu and the bar at the top leave them open, so one
 * can take a question or a command along to another page.
 */
export function usePageClick(...minimize: [() => void, () => void]) {
  const [first, second] = minimize;
  useEffect(() => {
    const clicked = (e: MouseEvent) => {
      const at = e.target;
      if (!(at instanceof Element) || at.closest("[data-assistant]")) return;
      if (!at.closest("dialog, [data-keeps-panels], [data-page]")?.matches("dialog, [data-page]")) return;
      // Who selects text on the page probably wants to paste it into a panel.
      const chosen = getSelection();
      if (chosen && !chosen.isCollapsed && chosen.containsNode(at, true)) return;
      first();
      second();
    };
    // Before the page handles it: a button there may open a panel, and that has to win.
    document.addEventListener("click", clicked, true);
    return () => document.removeEventListener("click", clicked, true);
  }, [first, second]);
}

/** A dot on the button of a panel that is minimized. */
export const Minimized = ({ panel }: { panel: Panel }) =>
  panel.state === "minimized" && <span title="Minimized" className="size-1.5 rounded-full bg-accent" />;
