import { Check, ChevronDown, Plus } from "lucide-react";
import { Fragment, type InputHTMLAttributes, type KeyboardEvent, type ReactNode, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { useCards, useInterfaces } from "./api";
import type { Option } from "./making";
import { live } from "./scope";

/** Up to this many fixed choices are seen at a glance, so their menu needs no search. */
const few = 7;

/** The look of an entry, in every menu. */
const row = (on: boolean) => `flex cursor-pointer items-center gap-2 rounded-sm px-2 py-1.5 ${on ? "bg-hover" : ""}`;
const Heading = ({ children }: { children: ReactNode }) => <p className="px-2 pt-2 pb-1 text-xs font-medium text-soft">{children}</p>;
const Mark = ({ on }: { on: boolean }) => <Check size={14} aria-hidden className={`shrink-0 ${on ? "" : "invisible"}`} />;

/** The zone of an interface and whether it is connected, next to its name. */
export function PortState({ of: o, brief = false, aligned = false }: { of?: Option; /** Below each other in a list. */ aligned?: boolean; /** Only a dot says whether it is connected, with words for the pointer and for screen readers. */ brief?: boolean }) {
  return o?.port ? live ? <LiveState port={o.port} zone={o.zone} brief={brief} aligned={aligned} /> : <Zone name={o.zone} /> : null;
}

const Zone = ({ name }: { name?: string }) => <span className="min-w-0 truncate font-sans text-xs text-soft">{name ?? "no zone"}</span>;

function LiveState({ port, zone, brief, aligned }: { port: string; zone?: string; brief: boolean; aligned: boolean }) {
  const all = useInterfaces().data;
  const now = all?.find((i) => i.name === port);
  // Such as one that is only in the draft yet.
  const words = !all ? "" : !now ? "not there" : now.up ? "connected" : "not connected";
  return (
    <span title={`${zone ? `Zone ${zone}` : "In no zone"}${words && `, ${words}`}`} className="ml-auto flex min-w-0 items-center gap-2 pl-2 font-sans text-xs text-soft">
      <Zone name={zone} />
      <span className={`flex shrink-0 items-center gap-1.5 ${aligned ? "w-24" : ""}`}>
        <span aria-hidden className={`size-2 shrink-0 rounded-full ${now?.up ? "bg-good" : "bg-line-strong"}`} />
        <span className={brief ? "sr-only" : now?.up ? "text-good" : ""}>{words}</span>
      </span>
    </span>
  );
}

const textOf = (o: Option) => `${o.value} ${o.label ?? ""} ${o.zone ?? ""}`;

/** What an entry says, with the network card that it stands for. */
const Title = ({ of: o, card }: { of: Option; card?: string }) => (
  <span className="min-w-0">
    <span className="block truncate">{o.label ?? o.value}</span>
    {card && <span className="block truncate font-sans text-xs text-soft">{card}</span>}
  </span>
);

/** Puts a list below its field, or above it where there is more room. */
function place(box: HTMLElement, field: HTMLElement) {
  const from = (field.closest("[data-box]") ?? field).getBoundingClientRect();
  const below = window.innerHeight - from.bottom - 12;
  const up = below < 280 && from.top > below;
  // Text that is longer than the field makes the list wider, and a search does not make it narrower again.
  if (!box.dataset.wide) {
    box.style.width = "max-content";
    box.dataset.wide = String(Math.min(Math.max(from.width, Math.min(box.offsetWidth + 16, 420)), window.innerWidth - 16));
  }
  const wide = Math.max(from.width, Number(box.dataset.wide));
  box.style.width = `${wide}px`;
  box.style.left = `${Math.max(8, Math.min(from.left, window.innerWidth - wide - 8))}px`;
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
  const cardOf = useCards(options.some((o) => o.port));
  const fit = options.filter((o) => `${o.find ?? textOf(o)} ${(o.port && cardOf(o.port)) ?? ""}`.toLowerCase().includes(words)).slice(0, 200);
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
    const away = (e: Event) => !(e.target instanceof Node && box.current?.contains(e.target)) && setOpen(false);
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
                <li role="presentation">
                  <Heading>{o.group}</Heading>
                </li>
              )}
              <li
                id={`${rest.id}-${n}`}
                role="option"
                aria-selected={o.value === value}
                className={row(n === at)}
                onPointerMove={() => at !== n && setAt(n)}
                onMouseDown={(e) => e.preventDefault()} // the input keeps the focus
                onClick={() => pick(o)}
              >
                <Mark on={o.value === value} />
                <Title of={o} card={o.port && cardOf(o.port)} />
                <PortState of={o} aligned />
                {o.note && <span className="ml-auto shrink-0 pl-4 font-sans text-xs text-soft tabular-nums">{o.note}</span>}
              </li>
            </Fragment>
          ))}
        </ul>
      )}
    </>
  );
}

/**
 * The menu to choose from a list, and the only one: the browser's own looks
 * different on each system. Long lists get a search. With several, it stays open
 * to choose more than one, and choosing again takes away. more are entries that
 * do something else, such as adding what is not there.
 */
export function Picker({ id, value, options, onPick, text, several = false, more = [], disabled, invalid, help, label, title, className = "", trigger }: {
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
  /** Its name, where no label stands next to it. */
  label?: string;
  title?: string;
  className?: string;
  /** What the closed menu looks like, if not like a field. */
  trigger?: ReactNode;
}) {
  const button = useRef<HTMLButtonElement>(null);
  const box = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);
  const wasOpen = useRef(false);
  const [search, setSearch] = useState("");
  const typed = useRef({ text: "", at: 0 });
  const [at, setAt] = useState(0);
  const words = search.trim().toLowerCase();
  const cardOf = useCards(options.some((o) => o.port));
  const found = options.filter((o) => `${o.find ?? textOf(o)} ${o.group ?? ""} ${(o.port && cardOf(o.port)) ?? ""}`.toLowerCase().includes(words));
  // Those of one group stand together, in the order of the first of each.
  const groups = [...new Set(found.map((o) => o.group))];
  const shown = groups.flatMap((g) => found.filter((o) => o.group === g));
  const all = shown.length + more.length;
  // Names that the user gives can become many, so their menus have it from the start.
  const searches = several || more.length > 0 || options.length > few || options.some((o) => o.group);
  const longest = several ? "" : options.reduce((a, o) => ((o.label ?? o.value).length > a.length ? (o.label ?? o.value) : a), "");
  const chosen = several ? undefined : options.find((o) => o.value === value[0]);

  // Also after each choice, because what is chosen can push the menu down.
  useLayoutEffect(() => {
    const b = box.current;
    if (!open || !b || !button.current) return;
    if (!b.matches(":popover-open")) b.showPopover();
    place(b, button.current);
  }, [open, value.length]);
  useEffect(() => {
    const b = box.current;
    if (!open || !b) return;
    b.querySelector<HTMLElement>("input, [role=listbox]")?.focus({ preventScroll: true });
    // It does not move along with the page.
    const away = (e: Event) => !(e.target instanceof Node && b.contains(e.target)) && b.hidePopover();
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

  const show = () => {
    setAt(several ? 0 : Math.max(0, shown.findIndex((o) => o.value === value[0])));
    setOpen(true);
  };
  const close = () => {
    box.current?.hidePopover();
    button.current?.focus();
  };
  const pick = (n: number) => {
    const o = shown[n];
    if (!o && !more[n - shown.length]) return;
    if (o && (several || o.value !== value[0])) onPick(o.value);
    if (!o || !several) close();
    if (!o) more[n - shown.length]?.onPick();
  };
  const keys = (e: KeyboardEvent) => {
    if (e.key === "Tab") return close(); // and on to what follows the field
    if (e.key === "ArrowDown") setAt(Math.max(0, Math.min(all - 1, at + 1)));
    else if (e.key === "ArrowUp") setAt(Math.max(0, at - 1));
    else if (e.key === "Enter") pick(at);
    else if (e.key === "Escape") {
      e.stopPropagation(); // the dialog stays
      close();
    } else if (searches) return;
    else if (e.key === "Home") setAt(0);
    else if (e.key === "End") setAt(Math.max(0, all - 1));
    else if (e.key === " ") pick(at);
    else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      // Without a search, typing goes to the entry that begins so.
      const now = Date.now();
      typed.current = { text: (now - typed.current.at < 800 ? typed.current.text : "") + e.key.toLowerCase(), at: now };
      const to = shown.findIndex((o) => (o.label ?? o.value).toLowerCase().startsWith(typed.current.text));
      if (to >= 0) setAt(to);
      e.stopPropagation(); // not a shortcut of the page
    } else return;
    e.preventDefault();
  };
  const entry = (n: number) => ({
    id: `${id}-${n}`,
    role: "option",
    className: row(n === at),
    onPointerMove: () => at !== n && setAt(n),
    onClick: () => pick(n),
  });
  const active = all ? `${id}-${at}` : undefined;
  let n = -1;
  return (
    <>
      <button
        ref={button}
        id={id}
        type="button"
        // So that it says its value after its label, as a menu of the browser does.
        role="combobox"
        data-value={value.join(" ")}
        disabled={disabled}
        aria-label={label}
        title={title}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? `${id}-list` : undefined}
        aria-invalid={invalid}
        aria-describedby={help}
        className={trigger ? className : `field flex items-center justify-between gap-2 text-left ${className}`}
        onPointerDown={() => (wasOpen.current = open)}
        onClick={(e) => {
          // The press of a pointer has closed it already, and must not open it again.
          if (e.detail === 0 || !wasOpen.current) show();
          wasOpen.current = false;
        }}
        onKeyDown={(e) => {
          if (open || (e.key !== "ArrowDown" && e.key !== "ArrowUp")) return;
          e.preventDefault();
          show();
        }}
      >
        {trigger ?? (
          <>
            <span className="grid min-w-0">
              <span className="truncate">{text}</span>
              {/* As wide as its longest entry, so that what stands next to it does not move with each choice. */}
              <span aria-hidden className="invisible h-0 truncate">{longest}</span>
            </span>
            <PortState of={chosen} />
            <ChevronDown size={16} aria-hidden className="shrink-0 text-soft" />
          </>
        )}
      </button>
      {open && (
        <div
          ref={box}
          popover="auto"
          // In a label, a click would also be one on the button.
          onClick={(e) => e.preventDefault()}
          onToggle={(e) => {
            if (e.newState !== "closed") return;
            setOpen(false);
            setSearch("");
          }}
          className="fixed m-0 flex-col overflow-hidden rounded-md border border-line bg-raised p-0 text-left font-sans text-sm font-normal text-ink shadow-lg open:flex"
        >
          {searches && (
            <input
              type="search"
              role="combobox"
              aria-label="Search"
              aria-expanded
              aria-controls={`${id}-list`}
              aria-activedescendant={active}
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
          )}
          <ul id={`${id}-list`} role="listbox" aria-label={label} aria-multiselectable={several} {...(searches ? {} : { tabIndex: -1, "aria-activedescendant": active, onKeyDown: keys })} className="min-h-0 flex-1 overflow-y-auto p-1 outline-none">
            {shown.length === 0 && <li className="px-2 py-1.5 text-soft">{words ? "Nothing matches." : "There is nothing to choose yet."}</li>}
            {groups.map((g) => (
              <li key={g ?? ""} role="presentation">
                {g && <Heading>{g}</Heading>}
                <ul role="group" aria-label={g}>
                  {found.filter((o) => o.group === g).map((o) => {
                    n++;
                    const on = value.includes(o.value);
                    return (
                      <li key={o.value} {...entry(n)} aria-selected={on}>
                        <Mark on={on} />
                        <Title of={o} card={o.port && cardOf(o.port)} />
                        <PortState of={o} aligned />
                        {o.note && <span className="ml-auto shrink-0 pl-4 font-sans text-xs text-soft tabular-nums">{o.note}</span>}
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

/** A menu for one of a few things, outside of a form of `Field`s. Use it instead of a select. */
export function Select({ value, options, onChange, ...rest }: { value: string; options: Option[]; onChange: (value: string) => void; label?: string; title?: string; className?: string; disabled?: boolean; trigger?: ReactNode }) {
  return <Picker {...rest} id={useId()} value={[value]} options={options} onPick={onChange} text={options.find((o) => o.value === value)?.label ?? (value || "Choose…")} />;
}
