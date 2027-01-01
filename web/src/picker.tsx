import { Check, ChevronDown, Plus } from "lucide-react";
import { Fragment, type InputHTMLAttributes, type KeyboardEvent, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { Option } from "./making";

/** From this many entries on, a menu gets a search. */
export const many = 12;

/** Puts a list below its field, or above it where there is more room. */
function place(box: HTMLElement, field: HTMLElement) {
  const from = (field.closest("[data-box]") ?? field).getBoundingClientRect();
  const below = window.innerHeight - from.bottom - 12;
  const up = below < 280 && from.top > below;
  box.style.left = `${from.left}px`;
  box.style.width = `${from.width}px`;
  box.style.maxHeight = `${Math.min(380, up ? from.top - 12 : below)}px`;
  box.style.top = up ? "auto" : `${from.bottom + 4}px`;
  box.style.bottom = up ? `${window.innerHeight - from.top + 4}px` : "auto";
}

/** An input for text that suggests entries, and takes anything else too. */
export function Suggest({ options, value, onText, onPick = onText, onKeyDown, onBlur, ...rest }: Omit<InputHTMLAttributes<HTMLInputElement>, "value" | "list"> & {
  id: string;
  options: Option[];
  value: string;
  onText: (text: string) => void;
  /** When choosing an entry does something else than typing it. */
  onPick?: (value: string) => void;
}) {
  const input = useRef<HTMLInputElement>(null);
  const box = useRef<HTMLUListElement>(null);
  const [open, setOpen] = useState(false);
  const [typed, setTyped] = useState(false); // until then, all entries show
  const [at, setAt] = useState(-1);
  const words = typed ? value.trim().toLowerCase() : "";
  const fit = options.filter((o) => (o.find ?? `${o.value} ${o.label ?? ""}`).toLowerCase().includes(words)).slice(0, 200);
  // Those of one group stand together, in the order of the first of each.
  const found = [...new Set(fit.map((o) => o.group))].flatMap((g) => fit.filter((o) => o.group === g));
  const shows = open && found.length > 0;
  useLayoutEffect(() => {
    const b = box.current;
    if (!shows || !b || !input.current) return;
    if (!b.matches(":popover-open")) b.showPopover();
    place(b, input.current);
  });
  useEffect(() => {
    if (!shows) return;
    const away = (e: Event) => !box.current?.contains(e.target as Node) && setOpen(false);
    window.addEventListener("scroll", away, true);
    window.addEventListener("resize", away);
    return () => {
      window.removeEventListener("scroll", away, true);
      window.removeEventListener("resize", away);
    };
  }, [shows]);
  const show = (typing: boolean) => {
    setOpen(true);
    setTyped(typing);
    setAt(-1);
  };
  const pick = (o: Option) => {
    onPick(o.value);
    setOpen(false);
  };
  const move = (to: number) => {
    setAt(to);
    document.getElementById(`${rest.id}-${to}`)?.scrollIntoView({ block: "nearest" });
  };
  return (
    <>
      <input
        {...rest}
        ref={input}
        role="combobox"
        aria-autocomplete="list"
        aria-expanded={shows}
        aria-controls={`${rest.id}-list`}
        aria-activedescendant={shows && at >= 0 ? `${rest.id}-${at}` : undefined}
        autoComplete="off"
        value={value}
        onClick={() => !open && show(false)}
        onChange={(e) => {
          onText(e.target.value);
          show(true);
        }}
        onBlur={(e) => {
          setOpen(false);
          onBlur?.(e);
        }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown" && !shows) show(false);
          else if (e.key === "ArrowDown") move(Math.min(found.length - 1, at + 1));
          else if (e.key === "ArrowUp" && shows) move(Math.max(-1, at - 1));
          else if (e.key === "Enter" && shows && found[at]) pick(found[at]);
          else if (e.key === "Escape" && shows) {
            e.stopPropagation(); // the dialog stays
            setOpen(false);
          } else return onKeyDown?.(e);
          e.preventDefault();
        }}
      />
      {shows && (
        <ul ref={box} id={`${rest.id}-list`} role="listbox" popover="manual" className="fixed m-0 overflow-y-auto rounded-md border border-line bg-raised p-1 text-sm text-ink shadow-lg">
          {found.map((o, n) => (
            <Fragment key={o.value}>
              {o.group && o.group !== found[n - 1]?.group && (
                <li role="presentation" className="px-2 pt-2 pb-1 text-xs font-medium text-soft">
                  {o.group}
                </li>
              )}
              <li
                id={`${rest.id}-${n}`}
                role="option"
                aria-selected={o.value === value}
                className={`cursor-pointer truncate rounded-sm px-2 py-1.5 ${n === at ? "bg-hover" : ""}`}
                onPointerMove={() => at !== n && setAt(n)}
                onMouseDown={(e) => e.preventDefault()} // the input keeps the focus
                onClick={() => pick(o)}
              >
                {o.label ?? o.value}
              </li>
            </Fragment>
          ))}
        </ul>
      )}
    </>
  );
}

/**
 * A menu with a search, for long lists. With several, it stays open to choose
 * more than one, and choosing again takes away. more are entries that do
 * something else, such as adding what is not there.
 */
export function Picker({ id, value, options, onPick, text, several = false, more = [], disabled, invalid, help }: {
  id: string;
  value: string[];
  options: Option[];
  onPick: (value: string) => void;
  /** What the closed menu says. */
  text: string;
  several?: boolean;
  more?: { label: string; onPick: () => void }[];
  disabled?: boolean;
  invalid?: boolean;
  help?: string;
}) {
  const button = useRef<HTMLButtonElement>(null);
  const box = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState("");
  const [at, setAt] = useState(0);
  const words = search.trim().toLowerCase();
  const found = options.filter((o) => `${o.value} ${o.label ?? ""} ${o.group ?? ""}`.toLowerCase().includes(words));
  // Those of one group stand together, in the order of the first of each.
  const groups = [...new Set(found.map((o) => o.group))];
  const shown = groups.flatMap((g) => found.filter((o) => o.group === g));
  const all = shown.length + more.length;

  // Also after each choice, because what is chosen can push the menu down.
  useLayoutEffect(() => {
    if (open && box.current && button.current) place(box.current, button.current);
  }, [open, value.length]);
  useEffect(() => {
    const b = box.current;
    if (!open || !b) return;
    b.showPopover();
    b.querySelector("input")?.focus();
    // It does not move along with the page.
    const away = (e: Event) => !b.contains(e.target as Node) && b.hidePopover();
    window.addEventListener("scroll", away, true);
    window.addEventListener("resize", away);
    return () => {
      window.removeEventListener("scroll", away, true);
      window.removeEventListener("resize", away);
    };
  }, [open]);
  useEffect(() => {
    if (open) document.getElementById(`${id}-${at}`)?.scrollIntoView({ block: "nearest" });
  }, [open, at, id]);

  const close = () => {
    box.current?.hidePopover();
    button.current?.focus();
  };
  const pick = (n: number) => {
    const o = shown[n];
    if (o) onPick(o.value);
    if (!o || !several) close();
    if (!o) more[n - shown.length]?.onPick();
  };
  const keys = (e: KeyboardEvent) => {
    if (e.key === "ArrowDown") setAt(Math.min(all - 1, at + 1));
    else if (e.key === "ArrowUp") setAt(Math.max(0, at - 1));
    else if (e.key === "Enter") pick(at);
    else if (e.key === "Escape") {
      e.stopPropagation(); // the dialog stays
      close();
    } else return;
    e.preventDefault();
  };
  const entry = (n: number) => ({
    id: `${id}-${n}`,
    role: "option",
    className: `flex cursor-pointer items-center gap-2 rounded-sm px-2 py-1.5 ${n === at ? "bg-hover" : ""}`,
    onPointerMove: () => at !== n && setAt(n),
    onClick: () => pick(n),
  });
  let n = -1;
  return (
    <>
      <button ref={button} id={id} type="button" disabled={disabled} aria-haspopup="listbox" aria-expanded={open} aria-invalid={invalid} aria-describedby={help} className="field flex items-center justify-between gap-2 text-left disabled:opacity-50" onClick={() => setOpen(true)}>
        <span className="truncate">{text}</span>
        <ChevronDown size={16} aria-hidden className="shrink-0 text-soft" />
      </button>
      {open && (
        <div
          ref={box}
          popover="auto"
          onToggle={(e) => {
            if (e.newState !== "closed") return;
            setOpen(false);
            setSearch("");
            setAt(0);
          }}
          className="fixed m-0 flex-col overflow-hidden rounded-md border border-line bg-raised p-0 text-sm text-ink shadow-lg open:flex"
        >
          <input
            type="search"
            role="combobox"
            aria-label="Search"
            aria-expanded
            aria-controls={`${id}-list`}
            aria-activedescendant={all ? `${id}-${at}` : undefined}
            autoComplete="off"
            className="field shrink-0 rounded-none! border-x-0! border-t-0!"
            placeholder="Search"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setAt(0);
            }}
            onKeyDown={keys}
          />
          <ul id={`${id}-list`} role="listbox" aria-multiselectable={several} className="min-h-0 flex-1 overflow-y-auto p-1">
            {shown.length === 0 && <li className="px-2 py-1.5 text-soft">Nothing matches.</li>}
            {groups.map((g) => (
              <li key={g ?? ""} role="presentation">
                {g && <p className="px-2 pt-2 pb-1 text-xs font-medium text-soft">{g}</p>}
                <ul role="group" aria-label={g}>
                  {found.filter((o) => o.group === g).map((o) => {
                    n++;
                    const on = value.includes(o.value);
                    return (
                      <li key={o.value} {...entry(n)} aria-selected={on}>
                        <Check size={14} aria-hidden className={`shrink-0 ${on ? "" : "invisible"}`} />
                        <span className="min-w-0 truncate">{o.label ?? o.value}</span>
                      </li>
                    );
                  })}
                </ul>
              </li>
            ))}
          </ul>
          {more.length > 0 && (
            <ul role="group" className="shrink-0 border-t border-line p-1">
              {more.map((m) => {
                n++;
                return (
                  <li key={m.label} {...entry(n)} aria-selected={false}>
                    <Plus size={14} aria-hidden className="shrink-0" /> {m.label}
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      )}
    </>
  );
}
