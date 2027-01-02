import { ArrowDown, ArrowUp, ArrowUpDown, Check as CheckIcon, CircleCheck, CircleX, Copy, Info, Sparkles, TriangleAlert, X } from "lucide-react";
import { type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, Children, Fragment, isValidElement, useContext, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { Asking } from "./asking";
import { DiagramSwitch, PageDiagram } from "./diagram";
import { type About, Help, plain } from "./help";
import { SettingsAndLog } from "./logs";

const looks = {
  main: "az-btn--primary",
  plain: "az-btn--secondary",
  quiet: "az-btn--ghost",
  danger: "az-btn--danger",
};

export function Button({ look = "plain", className = "", ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { look?: keyof typeof looks }) {
  return <button type="button" className={`az-btn ${looks[look]} ${className}`} {...rest} />;
}

export const CopyButton = ({ text }: { text: string }) => {
  const [done, setDone] = useState(false);
  return (
    <Button
      onClick={async () => {
        await navigator.clipboard.writeText(text);
        setDone(true);
      }}
    >
      <Copy size={16} /> {done ? "Copied" : "Copy"}
    </Button>
  );
};

export function IconButton({ label, className = "", ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { label: string }) {
  return <button type="button" aria-label={label} title={label} className={`az-iconbtn disabled:pointer-events-none disabled:opacity-40 ${className}`} {...rest} />;
}

/** A checkbox. Without children it needs an aria-label. */
export function Check({ children, className = "", ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  return (
    <label className={`az-check relative ${className}`}>
      <input type="checkbox" className="az-check__input" {...rest} />
      <span className="az-check__box">
        <CheckIcon size={12} strokeWidth={3} aria-hidden />
      </span>
      {children && <span className="text-ink">{children}</span>}
    </label>
  );
}

/** Turns something on or off at once. What only counts after Save is a Check. */
export function Switch({ on, label, ...rest }: Omit<ButtonHTMLAttributes<HTMLButtonElement>, "children"> & { on: boolean; label: string }) {
  return (
    <button type="button" role="switch" aria-checked={on} aria-label={label} title={on ? "On" : "Off"} {...rest} className={`relative h-4 w-7 shrink-0 rounded-full border transition-colors disabled:opacity-50 ${on ? "border-transparent bg-accent" : "border-line-strong bg-hover"}`}>
      <span aria-hidden className={`absolute top-1/2 size-2.5 -translate-y-1/2 rounded-full transition-[left] ${on ? "left-[14px] bg-panel" : "left-[2px] bg-[var(--color-soft)]"}`} />
    </button>
  );
}

const tones = { good: "az-badge--good", warn: "az-badge--warn", bad: "az-badge--bad", plain: "az-badge--neutral" };

/** mono is for names and addresses as the system writes them. */
export function Tag({ tone = "plain", mono = false, children }: { tone?: keyof typeof tones; mono?: boolean; children: ReactNode }) {
  return <span className={`az-badge text-xs ${tones[tone]} ${mono ? "font-mono" : ""}`}>{children}</span>;
}

const notices = {
  info: { look: "", icon: Info, color: "text-soft" },
  good: { look: "az-alert--good", icon: CircleCheck, color: "text-good" },
  warn: { look: "az-alert--warn", icon: TriangleAlert, color: "text-warn" },
  bad: { look: "az-alert--bad", icon: CircleX, color: "text-bad" },
};

export function Notice({ tone, children }: { tone: keyof typeof notices; children: ReactNode }) {
  const n = notices[tone];
  return (
    <div role={tone === "bad" ? "alert" : "status"} className={`az-alert text-ink ${n.look}`}>
      <n.icon size={16} aria-hidden className={`mt-0.5 shrink-0 ${n.color}`} />
      <div className="az-alert__body break-words">{children}</div>
    </div>
  );
}

export function PageHead({ title, about, children }: { title: string; about?: About; children?: ReactNode }) {
  return (
    <>
    <header className="mb-3 flex flex-wrap items-center justify-between gap-x-4 gap-y-3">
      <div className="min-w-0 flex-1 basis-80">
        <span className="flex items-center gap-2">
          <h1 className="min-w-0 text-xl leading-tight font-semibold tracking-[-0.02em] break-words">{title}</h1>
          {about && <Help title={title} about={about} />}
        </span>
      </div>
      <div className="flex flex-wrap items-center gap-2 empty:hidden">
        {children}
        <DiagramSwitch />
        <SettingsAndLog />
      </div>
    </header>
    <PageDiagram />
    </>
  );
}

export function Panel({ title, hush, state, about, actions, children, className = "", part }: { title?: string; /** Behind the title, such as a Tag that says on. */ state?: ReactNode; /** The title says nothing new to the eye, so only screen readers get it. */ hush?: boolean; /** What it is for, behind a question mark at the title. */ about?: About; /** Buttons at the right of the title, where they need no line of their own. */ actions?: ReactNode; children?: ReactNode; className?: string; /** The part of the configuration it edits, so that links find it. */ part?: string }) {
  return (
    <section data-part={part} className={`az-card overflow-hidden ${className}`}>
      {title && hush && <h2 className="sr-only">{title}</h2>}
      {title && !hush && (
        <div className="flex min-h-11 flex-wrap items-center justify-between gap-x-4 gap-y-1.5 border-line px-4 py-1.5 not-last:border-b">
          <div className="flex min-w-0 flex-1 basis-36 items-center gap-x-1.5">
            <h2 className="font-semibold">{title}</h2>
            {about && <Help title={title} about={about} />}
            {state}
          </div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

/** Lists longer than this get a search, and scroll in their frame. */
const long = 15;

/** What a cell shows, as text. Its sort says it better for what people read differently, such as a time. */
function textOf(n: ReactNode): string {
  if (typeof n === "string" || typeof n === "number") return String(n);
  if (Array.isArray(n)) return n.map(textOf).join(" ");
  if (!isValidElement<{ children?: ReactNode; sort?: string | number }>(n)) return "";
  return n.props.sort !== undefined ? String(n.props.sort) : textOf(n.props.children);
}

const cellOf = (row: ReactNode, n: number) => (isValidElement<{ children?: ReactNode }>(row) ? textOf(Children.toArray(row.props.children)[n]).trim() : "");

/** Numbers by size, the rest by letters, and what is empty at the end. */
function order(a: string, b: string, down: boolean) {
  if (!a || !b) return Number(!a) - Number(!b);
  const [x, y] = [Number(a), Number(b)];
  const n = Number.isNaN(x) || Number.isNaN(y) ? a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" }) : x - y;
  return down ? -n : n;
}

/**
 * A heading that sorts by its column. by is the field that is sorted by now,
 * with a minus in front for the largest first. children are more buttons.
 */
export function SortHead({ label, field, by, down = false, onSort, children }: { label: string; field: string; by: string; /** The first click puts the largest first. */ down?: boolean; onSort: (by: string) => void; children?: ReactNode }) {
  const on = by === field || by === `-${field}`;
  const Icon = !on ? ArrowUpDown : by === field ? ArrowUp : ArrowDown;
  return (
    <th aria-sort={!on ? "none" : by === field ? "ascending" : "descending"}>
      <span className="flex items-center gap-0.5">
        <button type="button" title={`Sort by ${label.toLowerCase()}`} className={`group/sort flex cursor-pointer items-center gap-1 whitespace-nowrap hover:text-ink ${on ? "text-ink" : ""}`} onClick={() => onSort(on ? (by === field ? `-${field}` : field) : down ? `-${field}` : field)}>
          {label}
          <Icon size={12} aria-hidden className={on ? "text-link" : "opacity-45 group-hover/sort:opacity-100"} />
        </button>
        {children}
      </span>
    </th>
  );
}

/**
 * A long list gets a search over what its rows show, and its heading stays in
 * sight. A page that has filters of its own says so. With sorts, a click on a
 * heading sorts the rows that are here. Give a Cell its sort when its text does
 * not sort well.
 */
export function Table({ head, children, empty, filtered, sorts }: { head: ReactNode[]; children: ReactNode[]; empty: string; filtered?: boolean; sorts?: boolean }) {
  const body = useRef<HTMLTableSectionElement>(null);
  const [search, setSearch] = useState("");
  const [by, setBy] = useState("");
  const [left, setLeft] = useState(-1);
  const find = !filtered && children.length > long;
  const words = find ? search.trim().toLowerCase() : "";
  // The rows come from the page, so look at what they show.
  useLayoutEffect(() => {
    const rows = body.current?.rows ?? [];
    let n = 0;
    for (const r of rows) {
      const off = words !== "" && !words.split(/\s+/).every((w) => r.textContent.toLowerCase().includes(w));
      if (r.hidden !== off) r.hidden = off;
      if (!off) n++;
    }
    setLeft(n);
  });
  if (children.length === 0) return <p className="px-4 py-3 text-center text-sm text-soft">{empty}</p>;
  const column = Number(by.replace("-", ""));
  const rows = by ? children.map((row) => ({ row, v: cellOf(row, column) })).sort((a, b) => order(a.v, b.v, by.startsWith("-"))).map((x) => x.row) : children;
  return (
    <>
      {find && (
        <div className="flex items-center gap-3 border-b border-line px-4 py-2">
          <input aria-label="Search this list" type="search" className="field max-w-sm" placeholder="Search this list" value={search} onChange={(e) => setSearch(e.target.value)} />
          <span role="status" className="text-xs text-soft tabular-nums">
            {words ? `${left} of ${children.length}` : children.length}
          </span>
        </div>
      )}
      <div className="az-list relative overflow-auto">
        <table className="az-table">
          <thead>
            <tr>
              {head.map((h, i) =>
                isValidElement(h) ? <Fragment key={i}>{h}</Fragment> : sorts && h ? <SortHead key={i} label={String(h)} field={String(i)} by={by} onSort={setBy} /> : <th key={i}>{h || <span className="sr-only">Actions</span>}</th>,
              )}
            </tr>
          </thead>
          <tbody ref={body}>{rows}</tbody>
        </table>
      </div>
      {words && left === 0 && <p className="px-4 py-3 text-center text-sm text-soft">Nothing matches.</p>}
    </>
  );
}

/** A few choices next to each other, of which one is on. */
export function Choice<T extends string>({ label, value, options, disabled, onChange }: { label: string; disabled?: boolean; value: T; options: { value: T; label: string; count?: number }[]; onChange: (v: T) => void }) {
  return (
    <div role="group" aria-label={label} className="az-seg max-w-full overflow-x-auto">
      {options.map((o) => (
        <button key={o.value} type="button" aria-pressed={o.value === value} disabled={disabled} className={`az-seg__item ${o.value === value ? "az-seg__item--active" : ""}`} onClick={() => onChange(o.value)}>
          {o.label}
          {o.count !== undefined && <span className="text-xs text-soft tabular-nums">{o.count}</span>}
        </button>
      ))}
    </div>
  );
}

/** One of a few choices that need a sentence each. why says what makes a choice impossible now. */
export function Pick<T extends string>({ label, value, options, onChange }: { label: string; value: T | ""; options: { value: T; label: string; help: About; why?: string }[]; onChange: (v: T) => void }) {
  const name = useId();
  return (
    <fieldset className="space-y-2">
      <legend className="mb-2 text-sm font-medium text-ink-2">{label}</legend>
      {options.map((o) => (
        <div key={o.value} className={`flex items-center gap-2 rounded-md border pr-3 ${o.value === value ? "border-link bg-hover" : "border-line"}`}>
        <label className={`flex min-w-0 flex-1 items-start gap-3 py-2.5 pl-3 ${o.why ? "opacity-55" : "cursor-pointer"}`}>
          <input type="radio" name={name} className="mt-0.5 accent-accent" aria-describedby={`${name}-${o.value}`} value={o.value} checked={o.value === value} disabled={Boolean(o.why)} onChange={() => onChange(o.value)} />
          <span className="min-w-0">
            <span className="block text-sm font-medium text-ink">{o.label}</span>
            <span id={`${name}-${o.value}`} className={o.why ? "mt-0.5 block text-xs text-soft" : "sr-only"}>{o.why ?? plain(o.help)}</span>
          </span>
        </label>
        <Help title={o.label} about={o.help} />
        </div>
      ))}
    </fieldset>
  );
}

/** sort is what a list sorts by, where that differs from what one reads. */
export const Cell = ({ children, className = "" }: { children?: ReactNode; className?: string; sort?: string | number }) => <td className={`align-middle first:text-ink ${className}`}>{children}</td>;

/** wide is for forms with many inputs. */
export function Dialog({ title, about, onClose, children, side = false, wide = false }: { title: string; /** What it does, behind a question mark at the title. */ about?: About; onClose: () => void; children: ReactNode; side?: boolean; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  const ask = useContext(Asking);
  useEffect(() => {
    ref.current?.showModal();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-label={title}
      onClose={(e) => e.target === ref.current && onClose()} // and not when one on top of it closes
      onKeyDown={(e) => {
        if (e.key !== "Escape") return;
        // The browser can take one key for two dialogs on top of each other.
        e.stopPropagation();
        if (e.defaultPrevented) return;
        e.preventDefault();
        ref.current?.close();
      }}
      onCancel={(e) => e.target !== ref.current && e.stopPropagation()}
      className={`p-0 ${side ? "az-drawer right-0 mr-0 ml-auto h-dvh max-h-none w-full max-w-[min(36rem,100vw)]" : `az-modal m-auto max-h-[94dvh] w-full p-0 ${wide ? "max-w-[min(1080px,calc(100vw-24px))]" : "max-w-[min(570px,calc(100vw-24px))]"}`} not-open:hidden`}
    >
      <div className="sticky top-0 z-10 flex w-full items-center justify-between gap-4 border-b border-line bg-raised px-6 py-3">
        <div className="flex min-w-0 items-center gap-2">
          <h2 className="text-lg font-semibold">{title}</h2>
          {about && <Help title={title} about={about} />}
        </div>
        <div className="flex shrink-0 gap-1">
          {ask && (
            <IconButton label="Ask the assistant" onClick={ask}>
              <Sparkles size={16} />
            </IconButton>
          )}
          <IconButton label="Close" onClick={() => ref.current?.close()}>
            <X size={18} />
          </IconButton>
        </div>
      </div>
      <div className={`w-full p-6 ${side ? "min-h-0 flex-1 overflow-auto" : ""}`}>{children}</div>
    </dialog>
  );
}

export function bytes(n: number) {
  const units = ["B", "kB", "MB", "GB", "TB", "PB"];
  let i = 0;
  while (n >= 1000 && i < units.length - 1) {
    n /= 1000;
    i++;
  }
  return `${i === 0 ? n : n.toFixed(1)} ${units[i]}`;
}

/** Shows a speed given in bytes per second. */
export const bits = (perSecond: number | undefined) => (perSecond === undefined ? "" : `${((perSecond * 8) / 1e6).toFixed(perSecond > 1.25e6 ? 0 : 2)} Mbit/s`);

/** Shows bits per second in a few letters, for graphs. */
export function rate(perSecond: number) {
  const units = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"];
  let i = 0;
  while (perSecond >= 1000 && i < units.length - 1) {
    perSecond /= 1000;
    i++;
  }
  return `${perSecond >= 100 || Number.isInteger(perSecond) ? Math.round(perSecond) : perSecond.toFixed(1)} ${units[i]}`;
}

export function duration(seconds: number) {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  return d > 0 ? `${d} d ${h} h` : h > 0 ? `${h} h ${m} min` : `${m} min`;
}

export const when = (iso: string) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
