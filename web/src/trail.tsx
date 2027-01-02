import { ArrowLeft, ArrowRight } from "lucide-react";
import { useLayoutEffect, useState } from "react";
import { NavigationType, useLocation, useNavigate, useNavigationType } from "react-router";
import { IconButton } from "./ui";

// Only for this tab, like the history of the browser that it follows.
const key = "kvguard-trail";
type Trail = { at: number; paths: string[] };

function load(): Trail {
  try {
    const t = JSON.parse(sessionStorage.getItem(key) ?? "") as Trail;
    if (Array.isArray(t.paths) && typeof t.at === "number") return t;
  } catch {
    // Nothing yet.
  }
  return { at: 0, paths: [] };
}

/** The pages before and after this one, each once even if its filters changed in between, and those of late. */
export function useTrail() {
  const { pathname, key: entry } = useLocation();
  const kind = useNavigationType();
  const [trail, setTrail] = useState(load);
  // Before the page is drawn, so it never shows the way back from another one.
  useLayoutEffect(() => {
    // The router numbers the entries of the history.
    const at = (window.history.state as { idx?: number } | null)?.idx ?? 0;
    setTrail((t) => {
      // Only a new page takes away those one could go forward to.
      const paths = kind === NavigationType.Push ? t.paths.slice(0, at) : t.paths.slice();
      paths[at] = pathname;
      const next = { at, paths };
      try {
        sessionStorage.setItem(key, JSON.stringify(next));
      } catch {
        // Then it lasts until the page loads again.
      }
      return next;
    });
  }, [pathname, entry]);
  const { at, paths } = trail;
  const before = paths.slice(0, at).findLastIndex((p) => p && p !== pathname);
  const after = paths.findIndex((p, i) => i > at && p !== pathname);
  return {
    back: before < 0 ? undefined : { by: before - at, path: paths[before]! },
    next: after < 0 ? undefined : { by: after - at, path: paths[after]! },
    recent: [...new Set([...paths].reverse())].filter((p) => p && p !== pathname).slice(0, 6),
  };
}

/** Goes back and forward between pages, and says where that leads. */
export function Trail({ trail, label }: { trail: ReturnType<typeof useTrail>; label: (path: string) => string }) {
  const go = useNavigate();
  const { back, next } = trail;
  return (
    <div className="flex shrink-0 items-center">
      <button type="button" disabled={!back} aria-label={back ? `Back to ${label(back.path)}` : "Back"} title={back && `Back to ${label(back.path)}`} className="flex h-[var(--control)] items-center gap-1.5 rounded-md px-1.5 text-sm text-soft hover:bg-hover hover:text-ink disabled:pointer-events-none disabled:opacity-40" onClick={() => back && void go(back.by)}>
        <ArrowLeft size={16} aria-hidden /> {back && <span className="max-w-32 truncate max-xl:hidden">{label(back.path)}</span>}
      </button>
      <IconButton label={next ? `Forward to ${label(next.path)}` : "Forward"} disabled={!next} className="max-md:hidden" onClick={() => next && void go(next.by)}>
        <ArrowRight size={16} />
      </IconButton>
    </div>
  );
}
