import { useQuery } from "@tanstack/react-query";
import { ChevronDown, ListFilter, Plus, X } from "lucide-react";
import { Fragment, type ReactNode, useEffect, useLayoutEffect, useRef, useState } from "react";
import { useDraft } from "./api";
import { zoneOf } from "./objects";
import { PortState } from "./picker";
import { both, grouped, groups, part, values, withValues } from "./search";
import { Check, Choice } from "./ui";

export type FilterField = { field: string; label: string; /** What people see instead of a value. */ show?: (value: string) => string; /** What one can type. */ hint?: string };
export type FilterValue = { value: string; label?: string; count: number };
export type Filters = {
  fields: FilterField[];
  search: string;
  onChange: (search: string) => void;
  /** Asks the firewall which values there are in what a search finds. */
  load: (field: string, search: string) => Promise<FilterValue[]>;
  /** For the cache: what else the answer depends on. */
  about: unknown;
};

const named = (f: Filters, field: string) => f.fields.find((x) => x.field === field) ?? { field, label: field };
const shown = (x: FilterField, v: string, label?: string) => (v === "none" ? "not known" : (label ?? x.show?.(v) ?? v));

/** Changes one group of the search. A group after the last is a new one. */
function useGroup(f: Filters, n?: number) {
  const gs = groups(f.search);
  const at = n ?? Math.max(0, (gs?.length ?? 1) - 1);
  const group = gs?.[at] ?? [];
  const change = (to: string[]) => {
    if (!gs) return f.onChange(both(f.search, to.join(" ")));
    const all = [...gs];
    all[at] = to;
    f.onChange(grouped(all));
  };
  return { group, change };
}

/** The values of a field to choose from, with how often each is there. */
function Values({ f, field, group, change }: { f: Filters; field: FilterField; group: string[]; change: (to: string[]) => void }) {
  const config = useDraft().data?.config;
  const only = values(group, field.field, false);
  const out = values(group, field.field, true);
  const [not, setNot] = useState(only.length === 0 && out.length > 0);
  const [text, setText] = useState("");
  const chosen = not ? out : only;
  // What the other filters leave, so that no choice leads to nothing.
  const rest = withValues(withValues(group, field.field, [], false), field.field, [], true).join(" ");
  const list = useQuery({ queryKey: ["filter-values", f.about, field.field, rest], queryFn: () => f.load(field.field, rest), staleTime: 5000 });
  const words = text.trim().toLowerCase();
  const known = list.data ?? [];
  const all: FilterValue[] = [...chosen.filter((v) => !known.some((k) => k.value === v)).map((value) => ({ value, count: 0 })), ...known];
  const found = all.filter((v) => `${v.value} ${shown(field, v.value, v.label)}`.toLowerCase().includes(words));
  const set = (vs: string[], as = not) => change(withValues(group, field.field, vs, as));
  const flip = (v: string) => set(chosen.includes(v) ? chosen.filter((x) => x !== v) : [...chosen, v]);
  const add = () => {
    if (!text.trim()) return;
    const exact = found.find((v) => v.value.toLowerCase() === words || shown(field, v.value, v.label).toLowerCase() === words);
    const v = exact?.value ?? text.trim();
    if (!chosen.includes(v)) set([...chosen, v]);
    setText("");
  };
  return (
    <>
      <div className="space-y-2 border-b border-line p-2.5">
        <div className="flex items-center justify-between gap-2">
          <Choice
            label={`How ${field.label} counts`}
            value={not ? "not" : "is"}
            options={[{ value: "is", label: "Is" }, { value: "not", label: "Is not" }]}
            onChange={(v) => {
              setNot(v === "not");
              if (chosen.length > 0) change(withValues(withValues(group, field.field, [], not), field.field, chosen, v === "not"));
            }}
          />
          {chosen.length > 0 && (
            <button type="button" className="text-xs text-link hover:underline" onClick={() => set([])}>
              Clear
            </button>
          )}
        </div>
        <input
          aria-label={`Find or type: ${field.label}`}
          type="search"
          autoComplete="off"
          spellCheck={false}
          className="field"
          placeholder={field.hint ?? "Find or type, also with * at the end"}
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key !== "Enter") return;
            e.preventDefault();
            add();
          }}
        />
      </div>
      <ul className="max-h-72 overflow-y-auto p-1">
        {found.slice(0, 200).map((v) => (
          <li key={v.value} className="flex items-center gap-2 rounded-sm px-1.5 py-1 hover:bg-hover">
            <Check className="min-w-0 flex-1 [&>span:last-child]:truncate" checked={chosen.includes(v.value)} onChange={() => flip(v.value)}>
              {shown(field, v.value, v.label)}
            </Check>
            {field.field === "interface" && config && <PortState of={{ value: v.value, port: v.value, zone: zoneOf(config, v.value) }} brief />}
            {v.count > 0 && <span className="text-xs text-soft tabular-nums">{v.count.toLocaleString()}</span>}
          </li>
        ))}
        {found.length === 0 && !text.trim() && <li className="px-2 py-2 text-soft">{list.error?.message ?? (list.isPending ? "Loading…" : "No values at this time. You can type one.")}</li>}
        {text.trim() && (
          <li>
            <button type="button" className="flex w-full items-center gap-2 rounded-sm px-1.5 py-1.5 text-left text-link hover:bg-hover" onClick={add}>
              <Plus size={14} aria-hidden /> Use “{text.trim()}”
            </button>
          </li>
        )}
      </ul>
    </>
  );
}

/** A button that opens the values of a field. Without one, it asks for the field first. */
function FilterButton({ f, field, fields, n, label, className, onDone, children }: { f: Filters; field?: string; fields?: FilterField[]; n?: number; label: string; className: string; onDone?: () => void; children: ReactNode }) {
  const button = useRef<HTMLButtonElement>(null);
  const box = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);
  const [picked, setPicked] = useState<string>();
  const { group, change } = useGroup(f, n);
  const name = field ?? picked;
  useLayoutEffect(() => {
    const b = box.current;
    if (!open || !b || !button.current) return;
    if (!b.matches(":popover-open")) b.showPopover();
    const from = button.current.getBoundingClientRect();
    b.style.left = `${Math.max(8, Math.min(from.left, window.innerWidth - b.offsetWidth - 8))}px`;
    b.style.top = `${Math.max(8, Math.min(from.bottom + 4, window.innerHeight - Math.max(b.offsetHeight, 330) - 8))}px`;
    b.querySelector<HTMLElement>("input, button")?.focus();
  }, [open, picked]);
  useEffect(() => {
    if (!open) return;
    const away = (e: Event) => !(e.target instanceof Node && box.current?.contains(e.target)) && box.current?.hidePopover();
    window.addEventListener("scroll", away, true);
    window.addEventListener("resize", away);
    return () => {
      window.removeEventListener("scroll", away, true);
      window.removeEventListener("resize", away);
    };
  }, [open]);
  return (
    <>
      <button ref={button} type="button" aria-label={label} title={label} aria-haspopup="dialog" aria-expanded={open} className={className} onClick={(e) => (e.stopPropagation(), setOpen(!open))}>
        {children}
      </button>
      {open && (
        <div
          ref={box}
          popover="auto"
          role="dialog"
          aria-label={label}
          className="fixed m-0 w-72 overflow-hidden rounded-md border border-line-strong bg-raised p-0 text-left text-sm font-normal tracking-normal text-ink normal-case shadow-2xl"
          onClick={(e) => e.stopPropagation()}
          onToggle={(e) => {
            if (e.newState !== "closed") return;
            setOpen(false);
            setPicked(undefined);
            onDone?.();
          }}
        >
          {name ? (
            <>
              {!field && <p className="px-3 pt-2.5 text-xs font-semibold text-soft">{named(f, name).label}</p>}
              <Values key={name} f={f} field={named(f, name)} group={group} change={change} />
            </>
          ) : (
            <ul className="max-h-80 overflow-y-auto p-1">
              {(fields ?? f.fields).map((x) => (
                <li key={x.field}>
                  <button type="button" className="w-full rounded-sm px-2 py-1.5 text-left hover:bg-hover" onClick={() => setPicked(x.field)}>
                    {x.label}
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </>
  );
}

/** The filter of a column, in its heading. */
export function ColumnFilter({ f, field }: { f: Filters; field: string }) {
  const on = useGroup(f).group.some((w) => part(w).field === field);
  return (
    <FilterButton f={f} field={field} label={`Filter by ${named(f, field).label.toLowerCase()}`} className={`rounded-sm p-1 hover:bg-hover hover:text-ink ${on ? "text-link" : "text-soft"}`}>
      <ListFilter size={13} aria-hidden />
    </FilterButton>
  );
}

const chip = "az-badge az-badge--neutral gap-1.5 text-xs";

/**
 * Filters to choose, in front of a log or a list. Each button adds to the last
 * group. Filters of one group have to fit together, and one group has to fit.
 */
export function FilterBar({ f, first, placeholder, children }: { f: Filters; /** This many fields have a button of their own. With none, all are behind one button next to the search. */ first: number; placeholder: string; children?: ReactNode }) {
  // What is typed searches after a moment. A click counts at once.
  const [text, setText] = useState(f.search);
  const sent = useRef(f.search);
  if (sent.current !== f.search) {
    sent.current = f.search;
    if (text.trim() !== f.search) setText(f.search);
  }
  useEffect(() => {
    if (text.trim() === f.search) return;
    const t = setTimeout(() => {
      sent.current = text.trim();
      f.onChange(text.trim());
    }, 350);
    return () => clearTimeout(t);
  }, [text]);
  const gs = groups(f.search);
  const filled = (gs ?? []).filter((g) => g.length > 0);
  const last = gs?.at(-1) ?? [];
  const without = (g: number, w: number) => f.onChange(grouped(filled.map((x, i) => (i === g ? x.filter((_, n) => n !== w) : x))));
  const more = f.fields.slice(first);
  const button = (on: boolean) => `az-btn az-btn--secondary gap-1! px-2.5! compact text-xs! ${on ? "border-link! text-link!" : ""}`;
  return (
    <div className="mb-2.5 space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        {children}
        <input
          aria-label="Search"
          type="search"
          spellCheck={false}
          autoCapitalize="none"
          className="field min-w-56 flex-1"
          maxLength={1000}
          placeholder={placeholder}
          title={`Words, or field:value with the fields ${f.fields.map((x) => x.field).join(", ")}. Commas give several values. Put or between two sides, not or a minus in front of what to leave out, and brackets around what belongs together.`}
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        {first === 0 && (
          <FilterButton f={f} fields={more} label="Filters" className="az-btn az-btn--secondary">
            <ListFilter size={15} aria-hidden /> Filters
          </FilterButton>
        )}
      </div>
      {first > 0 && <div role="group" aria-label="Filters" className="flex flex-wrap items-center gap-1.5">
        {f.fields.slice(0, first).map((x) => {
          const n = values(last, x.field, false).length + values(last, x.field, true).length;
          return (
            <FilterButton key={x.field} f={f} field={x.field} label={`Filter by ${x.label.toLowerCase()}`} className={button(n > 0)}>
              {x.label}
              {n > 0 && <span className="tabular-nums">{n}</span>}
              <ChevronDown size={13} aria-hidden />
            </FilterButton>
          );
        })}
        {more.length > 0 && (
          <FilterButton f={f} fields={more} label="More filters" className={button(more.some((x) => last.some((w) => part(w).field === x.field)))}>
            <ListFilter size={13} aria-hidden /> More
          </FilterButton>
        )}
      </div>}
      {!gs && (
        <div aria-label="Chosen filters" role="group" className="flex flex-wrap items-center gap-1.5 text-xs">
          <span className={`${chip} font-mono`}>{f.search}</span>
          <button type="button" className="px-1.5 text-link hover:underline" onClick={() => f.onChange("")}>
            Clear all
          </button>
        </div>
      )}
      {filled.length > 0 && (
        <div aria-label="Chosen filters" role="group" className="flex flex-wrap items-center gap-1.5 text-xs">
          {filled.map((g, i) => (
            <Fragment key={i}>
              {i > 0 && <span className="px-1 font-semibold text-link">or</span>}
              <span className={`flex flex-wrap items-center gap-1.5 ${filled.length > 1 ? "rounded-md border border-line px-1.5 py-1" : ""}`}>
                {g.map((w, n) => {
                  const p = part(w);
                  const x = p.field ? named(f, p.field) : undefined;
                  const says = x ? p.values.map((v) => shown(x, v)).join(p.not ? " and " : " or ") : p.values[0];
                  const inside = (
                    <>
                      <span className="text-soft">{x ? `${x.label} ${p.not ? "is not" : "is"}` : p.not ? "Without" : "Contains"}</span> <span className="font-medium">{says}</span>
                    </>
                  );
                  return (
                    <Fragment key={w}>
                      {n > 0 && <span className="text-soft">and</span>}
                      <span className={chip}>
                        {x ? (
                          <FilterButton f={f} field={x.field} n={i} label={`Change the filter ${x.label} ${p.not ? "is not" : "is"} ${says}`} className="max-w-80 cursor-pointer truncate hover:underline">
                            {inside}
                          </FilterButton>
                        ) : (
                          <span className="max-w-80 truncate">{inside}</span>
                        )}
                        <button type="button" aria-label={`Remove the filter ${w}`} className="cursor-pointer text-soft hover:text-ink" onClick={() => without(i, n)}>
                          <X size={11} aria-hidden />
                        </button>
                      </span>
                    </Fragment>
                  );
                })}
                {filled.length > 1 && (
                  <FilterButton f={f} n={i} label="Add a filter to this group" className="rounded-sm p-0.5 text-soft hover:text-ink">
                    <Plus size={13} aria-hidden />
                  </FilterButton>
                )}
              </span>
            </Fragment>
          ))}
          <FilterButton f={f} n={filled.length} label="Or: another group of filters" className="cursor-pointer rounded-sm px-1.5 py-0.5 text-link hover:bg-hover">
            + or
          </FilterButton>
          <button type="button" className="px-1.5 text-link hover:underline" onClick={() => f.onChange("")}>
            Clear all
          </button>
        </div>
      )}
    </div>
  );
}

