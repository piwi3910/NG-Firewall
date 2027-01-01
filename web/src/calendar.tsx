import { ChevronLeft, ChevronRight, X } from "lucide-react";
import { type ReactNode, useRef, useState } from "react";
import { ahead, big, date, dayOf, iso, later, months, type Period, short, starts, today, week, weeks, words } from "./times";
import { Button, IconButton } from "./ui";

const kinds = {
  week: { label: "Every week", fresh: {} },
  weekday: { label: "On a weekday of the month", fresh: { weeks: ["first"], days: ["monday"] } },
  day: { label: "On a day of the month", fresh: { monthDays: ["1"] } },
  dates: { label: "On chosen dates", fresh: { dates: [] } },
};
type Kind = keyof typeof kinds;
const kindOf = (p: Period): Kind => (p.dates ? "dates" : p.monthDays ? "day" : p.weeks ? "weekday" : "week");

/** Buttons of which any number can be on. */
function Several({ label, all, text = short, full = big, value, onChange }: { label: string; all: string[]; text?: (v: string) => string; full?: (v: string) => string; value: string[]; onChange: (v: string[]) => void }) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap gap-1">
      {all.map((v) => {
        const on = value.includes(v);
        return (
          <button key={v} type="button" aria-pressed={on} aria-label={full(v)} className={`min-w-7 rounded-sm border px-1.5 py-1 text-xs tabular-nums ${on ? "border-accent bg-accent text-on-accent" : "border-line-strong text-ink-2 hover:bg-hover"}`} onClick={() => onChange(all.filter((x) => (x === v ? !on : value.includes(x))))}>
            {text(v)}
          </button>
        );
      })}
    </div>
  );
}

const Row = ({ label, children }: { label: string; children: ReactNode }) => (
  <div className="flex items-start gap-3">
    <span className="w-16 shrink-0 pt-1 text-xs text-soft">{label}</span>
    {children}
  </div>
);

/** A month in which the days of a time range stand out. With onPick they can be chosen. */
function Calendar({ periods, zone, chosen, onPick }: { periods: Period[]; zone?: string; chosen: string[]; onPick?: (dates: string[]) => void }) {
  const now = today(zone).day;
  const [shown, show] = useState(() => `${iso(ahead(periods, zone, 1)[0]?.day ?? now).slice(0, 7)}-01`);
  const last = useRef("");
  const first = dayOf(shown);
  const move = (n: number) => {
    const d = new Date(first);
    show(iso(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + n, 1)));
  };
  const before = (new Date(first).getUTCDay() + 6) % 7;
  const cells = Array.from({ length: 42 }, (_, i) => later(first, i - before));
  const pick = (day: string, range: boolean) => {
    const on = !chosen.includes(day);
    const from = range && last.current ? last.current : day;
    const [a, b] = from < day ? [from, day] : [day, from];
    const days: string[] = [];
    for (let d = dayOf(a); iso(d) <= b && days.length < 400; d = later(d, 1)) days.push(iso(d));
    last.current = day;
    onPick!(range || on ? [...new Set([...chosen, ...days])].sort() : chosen.filter((x) => x !== day));
  };
  return (
    <div role="group" aria-label="Calendar" className="w-full max-w-72 rounded-md border border-line p-3 md:w-64">
      <div className="mb-2 flex items-center justify-between">
        <IconButton label="Month before" onClick={() => move(-1)}>
          <ChevronLeft size={16} />
        </IconButton>
        <span aria-live="polite" className="text-sm font-medium text-ink">{date(first, { month: "long", year: "numeric" })}</span>
        <IconButton label="Next month" onClick={() => move(1)}>
          <ChevronRight size={16} />
        </IconButton>
      </div>
      <div className="grid grid-cols-7 gap-0.5 text-center text-xs tabular-nums">
        {week.map((d) => (
          <span key={d} className="py-0.5 text-soft">{short(d).slice(0, 2)}</span>
        ))}
        {cells.map((day) => {
          const d = iso(day);
          const on = periods.some((p) => starts(p, day));
          const look = `rounded-sm py-1 ${on ? "bg-accent text-on-accent" : day === now ? "text-link" : "text-ink-2"} ${day === now ? "font-semibold underline" : ""} ${d.slice(0, 7) === shown.slice(0, 7) ? "" : "opacity-35"}`;
          const name = `${date(day)}${on ? ", holds" : ""}`;
          return onPick ? (
            <button key={d} type="button" aria-pressed={chosen.includes(d)} aria-label={name} className={`${look} ${on ? "" : "hover:bg-hover"}`} onClick={(e) => pick(d, e.shiftKey)}>
              {Number(d.slice(8))}
            </button>
          ) : (
            <span key={d} title={name} className={look}>{Number(d.slice(8))}</span>
          );
        })}
      </div>
    </div>
  );
}

/** Edits the periods of a time range, next to a calendar of when it holds. */
export function Times({ value, onChange, zone }: { value: Period[]; onChange: (v: Period[]) => void; zone?: string }) {
  const [used, setUsed] = useState(0);
  // The calendar belongs to the last period with dates that somebody touched.
  const dated = value[used]?.dates ? used : value.findIndex((p) => p.dates);
  const change = (i: number, p: Period) => onChange(value.map((x, j) => (j === i ? p : x)));
  const next = ahead(value, zone, 4);
  const add = () => {
    let n = value.length + 1;
    while (value.some((p) => p.name === `times-${n}`)) n++;
    setUsed(value.length);
    onChange([...value, { name: `times-${n}`, days: [], start: "", end: "" }]);
  };
  return (
    <div className="flex flex-col gap-5 md:flex-row">
      <div className="min-w-0 flex-1 space-y-3">
        {value.map((p, i) => {
          const kind = kindOf(p);
          const set = (more: Partial<Period>) => change(i, { ...p, ...more });
          const text = (label: string, key: "start" | "end" | "name", placeholder?: string) => (
            <label className="w-20 flex-1 text-xs text-soft">
              {label}
              <input className="field mt-1" value={p[key] ?? ""} placeholder={placeholder} autoComplete="off" onChange={(e) => set({ [key]: e.target.value })} />
            </label>
          );
          return (
            <div key={i} role="group" aria-label={p.name} className="space-y-2.5 rounded-md border border-line p-3" onFocus={() => setUsed(i)}>
              <div className="flex flex-wrap items-end gap-2">
                <label className="min-w-full flex-[2] text-xs text-soft sm:min-w-48">
                  Repeats
                  <select
                    className="field mt-1"
                    value={kind}
                    onChange={(e) => {
                      const { days: _d, weeks: _w, monthDays: _m, months: _o, dates: _t, ...rest } = p;
                      setUsed(i);
                      change(i, { ...rest, ...kinds[e.target.value as Kind].fresh });
                    }}
                  >
                    {Object.entries(kinds).map(([k, v]) => (
                      <option key={k} value={k}>{v.label}</option>
                    ))}
                  </select>
                </label>
                {text("From", "start", "00:00")}
                {text("Until", "end", "24:00")}
                {text("Name", "name")}
                <IconButton label={`Remove ${p.name}`} className="mb-1 shrink-0" onClick={() => onChange(value.filter((_, j) => j !== i))}>
                  <X size={16} />
                </IconButton>
              </div>
              {kind === "weekday" && (
                <Row label="Which">
                  <Several label="Which in the month" all={weeks} text={big} value={p.weeks ?? []} onChange={(v) => set({ weeks: v })} />
                </Row>
              )}
              {(kind === "week" || kind === "weekday" || (kind === "day" && p.days?.length)) && (
                <Row label="Days">
                  <Several label="Days of the week" all={week} value={p.days ?? []} onChange={(v) => set({ days: v })} />
                </Row>
              )}
              {kind === "day" && (
                <Row label="Dates">
                  <Several label="Days of the month" all={[...Array.from({ length: 31 }, (_, n) => String(n + 1)), "last"]} text={(v) => (v === "last" ? "Last day" : v)} value={p.monthDays ?? []} onChange={(v) => set({ monthDays: v })} />
                </Row>
              )}
              {(kind === "weekday" || kind === "day" || p.months?.length) && kind !== "dates" && (
                <Row label="Months">
                  <Several label="Months" all={months} value={p.months ?? []} onChange={(v) => set({ months: v.length ? v : undefined })} />
                </Row>
              )}
              {kind === "dates" && (
                <Row label="Dates">
                  <div className="min-w-0 space-y-1.5">
                    <p className="pt-1 text-xs text-soft">Click days in the calendar. Hold Shift for all days in between.</p>
                    {p.dates!.length > 0 && (
                      <ul className="flex max-h-24 flex-wrap gap-1 overflow-y-auto">
                        {p.dates!.map((d) => (
                          <li key={d} className="flex items-center rounded-sm bg-hover pl-2 text-xs">
                            {dayOf(d) ? date(dayOf(d)) : d}
                            <button type="button" aria-label={`Remove ${d}`} className="p-1 text-soft hover:text-bad" onClick={() => set({ dates: p.dates!.filter((x) => x !== d) })}>
                              <X size={12} />
                            </button>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </Row>
              )}
              {kind !== "dates" && <p className="text-xs text-soft">{kind === "weekday" && !(p.weeks?.length && p.days?.length) ? "Choose which, and a day of the week." : kind === "day" && !p.monthDays?.length ? "Choose a day of the month." : `${big(words(p))}.`}{kind === "week" && !p.days?.length ? " Choose days to limit it." : ""}</p>}
            </div>
          );
        })}
        <Button onClick={add}>Add more times</Button>
      </div>
      <div className="shrink-0 space-y-3">
        <Calendar periods={value} zone={zone} chosen={value[dated]?.dates ?? []} onPick={dated < 0 ? undefined : (dates) => change(dated, { ...value[dated]!, dates })} />
        <div aria-live="polite" className="text-xs text-soft">
          <p className="mb-1 font-medium text-ink-2">Next times</p>
          {next.length ? (
            <ul className="space-y-0.5">
              {next.map((n, i) => (
                <li key={i}>
                  {date(n.day)}, {n.hours}
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-warn">It never holds again</p>
          )}
          <p className="mt-1.5">Time zone of the firewall: {zone || "UTC"}</p>
        </div>
      </div>
    </div>
  );
}
