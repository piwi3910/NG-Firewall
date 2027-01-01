import { ChevronRight, type LucideIcon, LogOut, Menu, Moon, PanelLeftClose, PanelLeftOpen, Plus, Search, Star, Sun, X } from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { Link, NavLink, useLocation } from "react-router";
import { scope } from "./scope";
import { useTheme } from "./theme";
import { IconButton } from "./ui";

export type Page = { to: string; label: string; icon: LucideIcon; /** All pages it stands for, when they show as tabs. */ tabs?: string[] };
export type Section = { title: string; icon: LucideIcon; pages: Page[]; /** Adds a page to this section. */ add?: { label: string; run: () => void } };

const slimKey = "kvguard-menu-slim";
const storedSlim = () => {
  try {
    return localStorage.getItem(slimKey) === "1";
  } catch {
    return false; // the browser refuses storage
  }
};

/**
 * The menu. One section is open at a time, so nothing scrolls, and looking into
 * another one does not leave the page. Slim, it only has the sections, and their
 * pages open next to them.
 */
export function MainMenu({ sections, name, user, leave, favourites, onFavourite, switcher }: {
  sections: Section[];
  name: string;
  user: string;
  leave: () => void;
  favourites: string[];
  /** Missing while there is no place to keep them. */
  onFavourite?: (to: string) => void;
  switcher: (slim: boolean) => ReactNode;
}) {
  const { pathname } = useLocation();
  const { theme, toggle } = useTheme();
  const [slim, setSlim] = useState(storedSlim);
  const [peek, setPeek] = useState<string | null>(null); // the section one looks into. Empty: none
  const [open, setOpen] = useState(false); // on a small screen
  const ref = useRef<HTMLDivElement>(null);
  const at = (p: Page) => p.to === pathname || !!p.tabs?.includes(pathname);
  const has = (s?: Section) => !!s?.pages.some(at);
  const chosen = sections.find((s) => s.title === peek);
  // A favourite is in two sections. The one it was opened from stays open.
  const here = !slim && has(chosen) ? chosen : sections.findLast(has);
  useEffect(() => {
    setPeek((now) => (!slim && has(sections.find((s) => s.title === now)) ? now : null));
    setOpen(false);
  }, [pathname]);
  useEffect(() => {
    if (!slim || !peek) return;
    const away = (e: Event) => {
      if (e instanceof KeyboardEvent ? e.key === "Escape" : !ref.current?.contains(e.target as Node)) setPeek(null);
    };
    document.addEventListener("pointerdown", away);
    document.addEventListener("keydown", away);
    return () => {
      document.removeEventListener("pointerdown", away);
      document.removeEventListener("keydown", away);
    };
  }, [peek, slim]);
  const setSlimmer = (v: boolean) => {
    setSlim(v);
    setPeek(null);
    try {
      localStorage.setItem(slimKey, v ? "1" : "");
    } catch {
      // It lasts until the page is loaded again.
    }
  };

  const pages = (s: Section) => (
    <ul>
      {s.pages.map((p) => {
        const kept = favourites.includes(p.to);
        return (
          <li key={p.to} className="group/item relative">
            <Link to={p.to} aria-current={at(p) ? "page" : undefined} className={`az-nav__item gap-2.5! py-[4px]! pr-6! pl-3! text-sm! hover:no-underline ${at(p) ? "az-nav__item--active" : ""}`}>
              <p.icon size={14} aria-hidden className="shrink-0" /> <span className="truncate">{p.label}</span>
            </Link>
            {onFavourite && (
              <button
                type="button"
                aria-label={kept ? `Take ${p.label} out of the favourites` : `Add ${p.label} to the favourites`}
                title={kept ? "Take out of the favourites" : "Add to the favourites"}
                className={`absolute top-1/2 right-1 -translate-y-1/2 rounded-sm p-1 hover:text-ink focus-visible:opacity-100 ${kept ? "text-warn" : "text-soft"} ${kept && s.title === "Favourites" ? "opacity-0 group-hover/item:opacity-100" : kept ? "" : "opacity-0 group-hover/item:opacity-100"}`}
                onClick={() => onFavourite(p.to)}
              >
                <Star size={12} aria-hidden fill={kept ? "currentColor" : "none"} />
              </button>
            )}
          </li>
        );
      })}
      {s.add && (
        <li>
          <button type="button" className="az-nav__item w-full gap-2.5! py-[4px]! pl-3! text-sm! text-soft!" onClick={s.add.run}>
            <Plus size={14} aria-hidden className="shrink-0" /> {s.add.label}
          </button>
        </li>
      )}
    </ul>
  );
  /** All sections, of which one shows its pages. */
  const list = (
    <ul className="space-y-px">
      {sections.map((s) => {
        const on = peek === null ? s === here : peek === s.title;
        return (
          <li key={s.title}>
            <button type="button" aria-expanded={on} className={`flex w-full items-center gap-2.5 rounded-md px-2.5 py-[5px] text-left text-sm font-medium hover:bg-hover hover:text-ink ${s === here ? "text-ink" : "text-ink-2"}`} onClick={() => setPeek(on ? "" : s.title)}>
              <s.icon size={16} aria-hidden className={`shrink-0 ${s === here ? "text-accent" : "text-soft"}`} />
              <span className="min-w-0 flex-1 truncate">{s.title}</span>
              <ChevronRight size={13} aria-hidden className={`shrink-0 text-soft transition-transform ${on ? "rotate-90" : ""}`} />
            </button>
            {on && <div className="mt-0.5 mb-1 ml-[18px] border-l border-line pl-1.5">{pages(s)}</div>}
          </li>
        );
      })}
    </ul>
  );
  const foot = (
    <>
      <IconButton label={theme === "dark" ? "Use light colours" : "Use dark colours"} onClick={toggle}>
        {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
      </IconButton>
      <IconButton label="Sign out" onClick={leave}>
        <LogOut size={15} />
      </IconButton>
      {scope.kind === "own" ? (
        <NavLink to="/account" title={`Your account, ${user}`} aria-label={`Your account, ${user}`} className="az-avatar no-underline!">
          {user.slice(0, 2).toUpperCase()}
        </NavLink>
      ) : (
        <span className="az-avatar" title={user}>
          {user.slice(0, 2).toUpperCase()}
        </span>
      )}
    </>
  );
  const peeked = slim ? sections.find((s) => s.title === peek) : undefined;
  return (
    <div ref={ref} className="z-30 border-line bg-panel max-md:border-b md:sticky md:top-0 md:flex md:h-dvh md:border-r">
      <div className="flex items-center gap-3 px-4 py-2.5 md:hidden">
        <img src="/logo.webp" alt="Kuvryn Guard" className="size-11" />
        <span className="min-w-0 flex-1 truncate font-semibold">{name}</span>
        <IconButton label={open ? "Close the menu" : "Open the menu"} aria-expanded={open} aria-controls="menu" onClick={() => setOpen(!open)}>
          {open ? <X size={18} /> : <Menu size={18} />}
        </IconButton>
      </div>
      {open && (
        <nav id="menu" aria-label="Main" className="space-y-4 px-3 pb-4 md:hidden">
          {switcher(false)}
          {list}
          <div className="flex items-center gap-3 px-3">{foot}</div>
        </nav>
      )}
      {slim ? (
        <nav aria-label="Sections" className="flex w-14 flex-col items-stretch gap-1 px-1.5 py-2 max-md:hidden">
          {switcher(true)}
          <ul className="min-h-0 flex-1 space-y-0.5 overflow-y-auto pt-1 [scrollbar-width:none]">
            {sections.map((s) => (
              <li key={s.title}>
                <button type="button" aria-label={s.title} title={s.title} aria-expanded={s === peeked} className={`grid h-9 w-full place-items-center rounded-md hover:bg-hover hover:text-ink ${s === (peeked ?? here) ? "bg-[var(--az-selected-bg)] text-[var(--az-selected-text)]!" : "text-soft"}`} onClick={() => setPeek(s === peeked ? null : s.title)}>
                  <s.icon size={17} aria-hidden />
                </button>
              </li>
            ))}
          </ul>
          <div className="flex flex-col items-center gap-1">
            <IconButton label="Show the names in the menu" onClick={() => setSlimmer(false)}>
              <PanelLeftOpen size={15} />
            </IconButton>
            {foot}
          </div>
        </nav>
      ) : (
        <nav aria-label="Main" className="flex w-[220px] flex-col px-2 py-2 max-md:hidden">
          <img src="/logo.webp" alt="Kuvryn Guard" className="mx-auto mt-1 mb-2 size-32" />
          {switcher(false)}
          <div className="mt-2 min-h-0 flex-1 overflow-y-auto [scrollbar-width:thin]">{list}</div>
          <div className="flex items-center gap-1 border-t border-line pt-2">
            <IconButton label="Make the menu slim" onClick={() => setSlimmer(true)}>
              <PanelLeftClose size={15} />
            </IconButton>
            <span className="flex-1" />
            {foot}
          </div>
        </nav>
      )}
      {peeked && (
        <nav aria-label={peeked.title} className="absolute top-0 left-14 h-dvh w-[220px] overflow-y-auto border-x border-line bg-panel px-2 py-3 shadow-2xl max-md:hidden">
          <p className="az-eyebrow px-3 pb-2">{peeked.title}</p>
          {pages(peeked)}
        </nav>
      )}
    </div>
  );
}

/** The pages of one item of the menu, above each of them. The star keeps the page that is open. */
export function PageTabs({ item, tabs, favourites, onFavourite }: { item?: string; tabs: { to: string; label: string; tab?: string }[]; favourites: string[]; onFavourite?: (to: string) => void }) {
  const { pathname } = useLocation();
  const ref = useRef<HTMLElement>(null);
  // On a small screen they do not all fit.
  useEffect(() => {
    const tab = ref.current?.querySelector('[aria-current="page"]');
    if (!tab) return;
    // Also once the fonts and the star are there, which change how much room there is.
    const sized = new ResizeObserver(() => void tab.scrollIntoView({ block: "nearest", inline: "center" }));
    for (const t of [ref.current!, ...ref.current!.children]) sized.observe(t);
    return () => sized.disconnect();
  }, [pathname]);
  const here = tabs.find((t) => t.to === pathname);
  if (tabs.length < 2) return null;
  const kept = favourites.includes(pathname);
  return (
    <div className="mb-4 flex items-center gap-3 border-b border-line">
      <nav ref={ref} aria-label={`Pages of ${item}`} className="az-tabs min-w-0 flex-1 border-b-0! [scrollbar-width:none]">
        {tabs.map((t) => (
          <Link key={t.to} to={t.to} aria-current={t === here ? "page" : undefined} className={`az-tab pt-1! pb-2.5! text-sm! hover:no-underline ${t === here ? "az-tab--active" : ""}`}>
            {t.tab ?? t.label}
          </Link>
        ))}
      </nav>
      {here && onFavourite && (
        <IconButton label={kept ? `Take ${here.label} out of the favourites` : `Add ${here.label} to the favourites`} className={`-translate-y-1 ${kept ? "text-warn!" : ""}`} onClick={() => onFavourite(pathname)}>
          <Star size={14} aria-hidden fill={kept ? "currentColor" : "none"} />
        </IconButton>
      )}
    </div>
  );
}

/** Opens the search, also with Ctrl K, ⌘ K or a slash. */
export function SearchButton({ onOpen }: { onOpen: () => void }) {
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      const typing = e.target instanceof HTMLElement && e.target.closest("input, textarea, select, [contenteditable]");
      if (!((e.key === "k" && (e.ctrlKey || e.metaKey)) || (e.key === "/" && !typing)) || document.querySelector("dialog[open]")) return;
      e.preventDefault();
      onOpen();
    };
    document.addEventListener("keydown", key);
    return () => document.removeEventListener("keydown", key);
  }, [onOpen]);
  const mac = /Mac|iPhone|iPad/.test(navigator.userAgent);
  return (
    <button type="button" className="field flex w-full max-w-md min-w-0 items-center gap-2.5 py-1.5! text-left text-sm text-soft!" onClick={onOpen}>
      <Search size={15} aria-hidden className="shrink-0" />
      <span className="flex-1 truncate">Search pages, settings, objects and devices</span>
      <kbd className="font-mono text-xs max-md:hidden">{mac ? "⌘ K" : "Ctrl K"}</kbd>
    </button>
  );
}
