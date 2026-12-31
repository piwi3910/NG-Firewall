import { type LucideIcon, LogOut, Menu, Moon, Search, Sun, X } from "lucide-react";
import { Fragment, useEffect, useRef, useState } from "react";
import { NavLink, useLocation } from "react-router";
import { ScopeChoice } from "./central";
import { scope } from "./scope";
import { useTheme } from "./theme";
import { IconButton } from "./ui";

export type Page = { to: string; label: string; icon: LucideIcon };
/** A section has pages, or is one itself. */
export type Section = { title: string; icon: LucideIcon; pages: Page[] };

const single = (s: Section) => s.pages.length === 1;

/**
 * The menu. The sections are always there, and the pages of one section next to
 * them, so nothing scrolls. Looking into another section does not leave the page.
 */
export function MainMenu({ sections, name, user, leave }: { sections: Section[]; name: string; user: string; leave: () => void }) {
  const { pathname } = useLocation();
  const { theme, toggle } = useTheme();
  const [peek, setPeek] = useState("");
  const [open, setOpen] = useState(false); // on a small screen
  const ref = useRef<HTMLDivElement>(null);
  const here = sections.find((s) => s.pages.some((p) => p.to === pathname));
  const docked = here && !single(here) ? here : undefined;
  const over = sections.find((s) => s.title === peek && s !== docked);
  useEffect(() => {
    setPeek("");
    setOpen(false);
  }, [pathname]);
  useEffect(() => {
    if (!peek) return;
    const away = (e: Event) => {
      if (e instanceof KeyboardEvent ? e.key === "Escape" : !ref.current?.contains(e.target as Node)) setPeek("");
    };
    document.addEventListener("pointerdown", away);
    document.addEventListener("keydown", away);
    return () => {
      document.removeEventListener("pointerdown", away);
      document.removeEventListener("keydown", away);
    };
  }, [peek]);
  const rail = (on: boolean) => `flex w-full flex-col items-center gap-1 rounded-md px-1 py-2 text-center text-[10px] leading-tight font-medium no-underline! hover:bg-hover hover:text-ink ${on ? "bg-[var(--az-selected-bg)] text-[var(--az-selected-text)]!" : "text-soft"}`;
  const pages = (s: Section) => (
    <>
      <p className="az-eyebrow px-3 pb-2">{s.title}</p>
      <ul>
        {s.pages.map((p) => (
          <li key={p.to}>
            <NavLink to={p.to} end className={({ isActive }) => `az-nav__item gap-2.5! px-3! py-[7px]! hover:no-underline ${isActive ? "az-nav__item--active" : ""}`}>
              <p.icon size={15} aria-hidden className="shrink-0" /> {p.label}
            </NavLink>
          </li>
        ))}
      </ul>
    </>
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
  return (
    <div ref={ref} className="z-30 border-line bg-panel max-md:border-b md:sticky md:top-0 md:flex md:h-dvh md:border-r">
      <div className="flex items-center gap-3 px-4 py-2.5 md:hidden">
        <img src="/icon.svg" alt="" className="size-7" />
        <span className="min-w-0 flex-1 truncate font-semibold">{name}</span>
        <IconButton label={open ? "Close the menu" : "Open the menu"} aria-expanded={open} aria-controls="menu" onClick={() => setOpen(!open)}>
          {open ? <X size={18} /> : <Menu size={18} />}
        </IconButton>
      </div>
      {open && (
        <nav id="menu" aria-label="Main" className="space-y-4 px-3 pb-4 md:hidden">
          <ScopeChoice />
          {sections.map((s) => (
            <Fragment key={s.title}>{pages(s)}</Fragment>
          ))}
          <div className="flex items-center gap-3 px-3">{foot}</div>
        </nav>
      )}
      <nav aria-label="Sections" className="flex w-[76px] flex-col px-1.5 py-3 max-md:hidden">
        <NavLink to="/" aria-label={`${name}, to the overview`} title={name} className="mb-2 self-center">
          <img src="/icon.svg" alt="" className="size-8" />
        </NavLink>
        <ul className="min-h-0 flex-1 space-y-0.5 overflow-y-auto [scrollbar-width:none]">
          {sections.map((s) => (
            <li key={s.title}>
              {single(s) ? (
                <NavLink to={s.pages[0]!.to} end className={rail(s === here)}>
                  <s.icon size={18} aria-hidden /> {s.pages[0]!.label}
                </NavLink>
              ) : (
                <button type="button" aria-expanded={s === docked || s === over} aria-controls="pages" className={rail(s === (over ?? here))} onClick={() => setPeek(s === docked || peek === s.title ? "" : s.title)}>
                  <s.icon size={18} aria-hidden /> {s.title}
                </button>
              )}
            </li>
          ))}
        </ul>
        <div className="flex flex-col items-center gap-1 pt-2">{foot}</div>
      </nav>
      {(docked || over) && (
        <nav id="pages" aria-label="Main" className={`w-[196px] overflow-y-auto border-l border-line bg-panel px-2 py-4 max-md:hidden ${docked ? "" : "absolute top-0 left-[76px] h-dvh border-r shadow-2xl"}`}>
          {pages((over ?? docked)!)}
        </nav>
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
