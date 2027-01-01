import { type ReactNode, useEffect, useRef, useState } from "react";

/** The colour of a series says what it is, on every page. */
export const colors = { receive: "var(--color-receive)", send: "var(--color-send)", stopped: "var(--color-stopped)", plain: "var(--color-receive)" };

export type Series = { label: string; color: string; /** -1 where nothing was measured. */ values: number[] };

export function useSize() {
  const ref = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ width: 0, height: 0 });
  useEffect(() => {
    const e = ref.current;
    if (!e) return;
    const o = new ResizeObserver(() => setSize({ width: e.clientWidth, height: e.clientHeight }));
    o.observe(e);
    return () => o.disconnect();
  }, []);
  return { ref, ...size };
}

/** The end of an axis: a round number that is not below the highest value, and its parts. */
export function scale(highest: number, parts = 4) {
  if (highest <= 0) return { top: 1, ticks: [0] };
  const rough = highest / parts;
  const power = 10 ** Math.floor(Math.log10(rough));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * power).find((s) => s >= rough) ?? 10 * power;
  const n = Math.ceil(highest / step - 1e-9);
  return { top: n * step, ticks: Array.from({ length: n + 1 }, (_, i) => i * step) };
}

const clock = (at: number, span: number) => {
  const d = new Date(at);
  if (span > 3 * 86400_000) return d.toLocaleDateString(undefined, { day: "numeric", month: "short" });
  return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: span < 5 * 60_000 ? "2-digit" : undefined });
};
const exact = (at: number, step: number) => new Date(at).toLocaleString(undefined, step < 86400_000 ? { weekday: "short", hour: "2-digit", minute: "2-digit", second: step < 60_000 ? "2-digit" : undefined } : { dateStyle: "medium" });

export function Legend({ series }: { series: { label: string; color: string }[] }) {
  return (
    <ul className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-soft">
      {series.map((s) => (
        <li key={s.label} className="flex items-center gap-1.5">
          <span aria-hidden className="h-0.5 w-3 rounded-full" style={{ background: s.color }} /> {s.label}
        </li>
      ))}
    </ul>
  );
}

type Props = {
  label: string;
  series: Series[];
  /** Time of the first value, and between two, in milliseconds. */
  from: number;
  step: number;
  format: (v: number) => string;
  /** Bars stand on each other. Lines do not. */
  bars?: boolean;
  empty?: string;
  /** Someone chose the time of a bar. */
  onPick?: (from: number, to: number) => void;
};

const gap = { left: 68, right: 10, top: 10, bottom: 20 };

/** A graph over time. It fills the height of what it is in. */
export function TimeChart({ label, series, from, step, format, bars, empty = "Nothing measured yet.", onPick }: Props) {
  const { ref, width, height } = useSize();
  const [at, setAt] = useState(-1);
  const n = Math.max(0, ...series.map((s) => s.values.length));
  const sums = bars ? Array.from({ length: n }, (_, i) => series.reduce((a, s) => a + Math.max(0, s.values[i] ?? 0), 0)) : [];
  const highest = bars ? Math.max(0, ...sums) : Math.max(0, ...series.flatMap((s) => s.values));
  const known = n > 0 && (bars ? highest > 0 : series.some((s) => s.values.some((v) => v >= 0)));
  const w = Math.max(0, width - gap.left - gap.right);
  const h = Math.max(0, height - gap.top - gap.bottom);
  const { top, ticks } = scale(highest, h < 110 ? 2 : 4);
  const slot = bars ? w / Math.max(1, n) : w / Math.max(1, n - 1);
  const x = (i: number) => gap.left + i * slot + (bars ? slot / 2 : 0);
  const y = (v: number) => gap.top + h - (v / top) * h;
  const thick = Math.min(24, Math.max(1, slot - 2));
  const marks = Math.min(n, Math.max(2, Math.floor(w / 110)));
  const span = n * step;
  const shown = at >= 0 && at < n ? at : -1;
  const find = (clientX: number) => {
    const left = ref.current?.getBoundingClientRect().left ?? 0;
    const i = (clientX - left - gap.left) / slot;
    return Math.min(n - 1, Math.max(0, bars ? Math.floor(i) : Math.round(i)));
  };
  return (
    <div ref={ref} className="relative h-full min-h-0 w-full">
      {!known && <p className="absolute inset-0 grid place-items-center text-sm text-soft">{empty}</p>}
      {known && w > 0 && (
        // Arrow keys read the values, like the pointer does.
        <svg
          width={width}
          height={height}
          role="img"
          aria-label={`${label}. ${shown >= 0 ? `${exact(from + shown * step, step)}: ${series.map((s) => `${s.label} ${(s.values[shown] ?? -1) < 0 ? "not measured" : format(s.values[shown]!)}`).join(", ")}` : "Use the arrow keys to read the values"}`}
          tabIndex={0}
          className={`absolute inset-0 touch-pan-y outline-offset-2 ${onPick ? "cursor-pointer" : ""}`}
          onPointerMove={(e) => setAt(find(e.clientX))}
          onPointerLeave={() => setAt(-1)}
          onBlur={() => setAt(-1)}
          onClick={(e) => {
            const i = find(e.clientX);
            onPick?.(from + i * step, from + (i + 1) * step);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter" && shown >= 0) onPick?.(from + shown * step, from + (shown + 1) * step);
            const d = e.key === "ArrowLeft" ? -1 : e.key === "ArrowRight" ? 1 : 0;
            if (!d) return;
            e.preventDefault();
            setAt(Math.min(n - 1, Math.max(0, shown < 0 ? n - 1 : shown + d)));
          }}
        >
          {ticks.map((t) => (
            <g key={t}>
              <line x1={gap.left} x2={width - gap.right} y1={y(t)} y2={y(t)} stroke="var(--color-line)" />
              <text x={gap.left - 8} y={y(t) + 3.5} textAnchor="end" fontSize={10} fill="var(--color-soft)">
                {format(t)}
              </text>
            </g>
          ))}
          {Array.from({ length: marks }, (_, k) => {
            const i = Math.round((k * (n - 1)) / Math.max(1, marks - 1));
            return (
              <text key={k} x={x(i)} y={height - 5} textAnchor={k === 0 ? "start" : k === marks - 1 ? "end" : "middle"} fontSize={10} fill="var(--color-soft)">
                {clock(from + i * step, span)}
              </text>
            );
          })}
          {bars && shown >= 0 && <rect x={x(shown) - slot / 2} y={gap.top} width={slot} height={h} fill="var(--color-hover)" />}
          {bars
            ? sums.map((sum, i) => {
                let below = 0;
                return (
                  sum > 0 && (
                    <g key={i}>
                      {series.map((s) => {
                        const v = Math.max(0, s.values[i] ?? 0);
                        if (v === 0) return null;
                        const bottom = y(below);
                        below += v;
                        const last = below === sum;
                        const room = below - v > 0 ? 1 : 0; // between two parts
                        const tall = Math.max(1, bottom - y(below) - room);
                        const r = last ? Math.min(3, thick / 2, tall) : 0;
                        const [l, t] = [x(i) - thick / 2, bottom - room - tall];
                        return <path key={s.label} fill={s.color} d={`M${l},${t + tall}V${t + r}Q${l},${t} ${l + r},${t}H${l + thick - r}Q${l + thick},${t} ${l + thick},${t + r}V${t + tall}Z`} />;
                      })}
                    </g>
                  )
                );
              })
            : series.map((s) => <Lines key={s.label} s={s} x={x} y={y} fill={series.length < 3} />)}
          {!bars && shown >= 0 && (
            <>
              <line x1={x(shown)} x2={x(shown)} y1={gap.top} y2={gap.top + h} stroke="var(--color-line-strong)" />
              {series.map((s) => (s.values[shown] ?? -1) >= 0 && <circle key={s.label} cx={x(shown)} cy={y(s.values[shown]!)} r={4} fill={s.color} stroke="var(--color-panel)" strokeWidth={2} />)}
            </>
          )}
        </svg>
      )}
      {shown >= 0 && known && (
        <div className="pointer-events-none absolute top-1 z-10 rounded-md border border-line-strong bg-raised px-2.5 py-2 text-xs whitespace-nowrap shadow-lg" style={x(shown) > width / 2 ? { right: width - x(shown) + 12 } : { left: x(shown) + 12 }}>
          <p className="mb-1 text-soft">{exact(from + shown * step, step)}</p>
          {series.map((s) => (
            <p key={s.label} className="flex items-center gap-1.5">
              <span aria-hidden className="h-0.5 w-3 rounded-full" style={{ background: s.color }} />
              <strong className="font-semibold text-ink tabular-nums">{(s.values[shown] ?? -1) < 0 ? "—" : format(s.values[shown]!)}</strong>
              <span className="text-soft">{s.label}</span>
            </p>
          ))}
        </div>
      )}
    </div>
  );
}

/** Draws a line, with holes where nothing was measured. */
function Lines({ s, x, y, fill }: { s: Series; x: (i: number) => number; y: (v: number) => number; fill?: boolean }) {
  const runs: [number, number][][] = [];
  let open = false;
  s.values.forEach((v, i) => {
    if (v < 0) return void (open = false);
    if (!open) runs.push([]);
    open = true;
    runs.at(-1)!.push([x(i), y(v)]);
  });
  return (
    <>
      {runs.map((r, i) => {
        const d = r.map(([a, b], j) => `${j ? "L" : "M"}${a.toFixed(1)},${b.toFixed(1)}`).join("");
        if (r.length === 1) return <circle key={i} cx={r[0]![0]} cy={r[0]![1]} r={2} fill={s.color} />;
        return (
          <g key={i}>
            {fill && <path d={`${d}L${r.at(-1)![0]},${y(0)}L${r[0]![0]},${y(0)}Z`} fill={s.color} opacity={0.1} />}
            <path d={d} fill="none" stroke={s.color} strokeWidth={1.75} strokeLinejoin="round" strokeLinecap="round" />
          </g>
        );
      })}
    </>
  );
}

/** A small line without axes, next to the number it is about. */
export function Spark({ values, color = colors.plain, top }: { values: number[]; color?: string; top?: number }) {
  const { ref, width, height } = useSize();
  const highest = top ?? Math.max(0, ...values);
  return (
    <div ref={ref} aria-hidden className="h-6 w-full">
      {width > 0 && values.length > 1 && (
        <svg width={width} height={height} className="block">
          <Lines s={{ label: "", color, values }} x={(i) => (i * width) / (values.length - 1)} y={(v) => height - 1 - (highest > 0 ? v / highest : 0) * (height - 3)} fill />
        </svg>
      )}
    </div>
  );
}

/** Names with a bar that compares them. */
export function Ranking({ rows, empty }: { rows: { key: string; label: ReactNode; value: number; text: string; title?: string; to?: () => void; hint?: string }[]; empty: string }) {
  const highest = Math.max(0, ...rows.map((r) => r.value));
  if (!rows.length) return <p className="grid h-full place-items-center px-4 py-6 text-center text-sm text-soft">{empty}</p>;
  return (
    <ul className="py-1">
      {rows.map((r) => {
        const inner = (
          <>
            <span className="flex items-baseline justify-between gap-3">
              <span className="min-w-0 truncate text-ink-2">{r.label}</span>
              <span className="shrink-0 text-xs text-ink tabular-nums">{r.text}</span>
            </span>
            <span aria-hidden className="mt-1 block h-[3px] rounded-full" style={{ width: `${Math.max(1, highest > 0 ? (100 * r.value) / highest : 0)}%`, background: colors.plain }} />
          </>
        );
        return (
          <li key={r.key} title={r.title}>
            {r.to ? (
              <button type="button" aria-description={r.hint} className="block w-full px-4 py-1.5 text-left text-sm hover:bg-hover" onClick={r.to}>
                {inner}
              </button>
            ) : (
              <div className="px-4 py-1.5 text-sm">{inner}</div>
            )}
          </li>
        );
      })}
    </ul>
  );
}

/** Parts of a whole get these colours in this order. What does not fit becomes "Others". */
const parts = ["var(--color-part-1)", "var(--color-part-2)", "var(--color-part-3)", "var(--color-part-4)", "var(--color-part-5)"];

export type Share = { key: string; label: string; value: number; text?: string; /** Only for a part that means good or bad. */ color?: string; to?: () => void };

/** A ring that shows how something is divided, with its parts named and counted next to it. */
export function Ring({ shares, total, unit, empty }: { shares: Share[]; /** What stands in the middle. */ total: string; unit?: string; empty: string }) {
  const { ref, width, height } = useSize();
  const [at, setAt] = useState("");
  const known = shares.filter((s) => s.value > 0);
  const shown = known.length > parts.length + 1 ? known.slice(0, parts.length) : known;
  const rest = known.slice(shown.length).reduce((a, s) => a + s.value, 0);
  const all: Share[] = rest ? [...shown, { key: "\n", label: "Others", value: rest, color: "var(--color-line-strong)" }] : shown;
  const sum = all.reduce((a, s) => a + s.value, 0);
  const beside = width > height * 1.35;
  const size = Math.max(60, Math.min(190, beside ? Math.min(height - 16, width * 0.45) : Math.min(width - 24, height * 0.55)));
  const r = 50 - 9;
  const around = 2 * Math.PI * r;
  let before = 0;
  return (
    <div ref={ref} className="h-full min-h-0 w-full">
      {!sum ? (
        <p className="grid h-full place-items-center px-4 text-center text-sm text-soft">{empty}</p>
      ) : (
        <div className={`flex h-full items-center gap-4 px-4 ${beside ? "" : "flex-col justify-center py-2"}`}>
          <svg viewBox="0 0 100 100" width={size} height={size} role="img" aria-label={`${total} ${unit ?? ""}: ${all.map((s) => `${s.label} ${s.text ?? s.value}`).join(", ")}`} className="shrink-0">
            {all.map((s, i) => {
              const long = (s.value / sum) * around;
              const room = all.length > 1 ? 1.2 : 0; // between two parts
              const from = before;
              before += long;
              return (
                <circle
                  key={s.key}
                  cx={50}
                  cy={50}
                  r={r}
                  fill="none"
                  stroke={s.color ?? parts[i] ?? parts.at(-1)}
                  strokeWidth={at === s.key ? 17 : 14}
                  strokeDasharray={`${Math.max(0.6, long - room)} ${around}`}
                  strokeDashoffset={-from}
                  transform="rotate(-90 50 50)"
                  onPointerEnter={() => setAt(s.key)}
                  onPointerLeave={() => setAt("")}
                >
                  <title>{`${s.label}: ${s.text ?? s.value} (${Math.round((100 * s.value) / sum)}%)`}</title>
                </circle>
              );
            })}
            <text x={50} y={unit ? 50 : 54} textAnchor="middle" fontSize={total.length > 6 ? 11 : 17} fontWeight={600} fill="var(--color-ink)">
              {total}
            </text>
            {unit && (
              <text x={50} y={61} textAnchor="middle" fontSize={7.5} fill="var(--color-soft)">
                {unit}
              </text>
            )}
          </svg>
          <ul className={`min-h-0 min-w-0 overflow-y-auto text-xs ${beside ? "max-h-full flex-1" : "w-full"}`}>
            {all.map((s, i) => {
              const inner = (
                <>
                  <span aria-hidden className="size-2 shrink-0 rounded-[2px]" style={{ background: s.color ?? parts[i] ?? parts.at(-1) }} />
                  <span className="min-w-0 flex-1 truncate text-left text-ink-2">{s.label}</span>
                  <span className="text-ink tabular-nums">{s.text ?? s.value.toLocaleString()}</span>
                </>
              );
              const look = `flex w-full items-center gap-2 rounded-sm px-1.5 py-[3px] ${at === s.key ? "bg-hover" : ""}`;
              return (
                <li key={s.key} onPointerEnter={() => setAt(s.key)} onPointerLeave={() => setAt("")}>
                  {s.to ? (
                    <button type="button" className={`${look} hover:bg-hover`} onClick={s.to}>
                      {inner}
                    </button>
                  ) : (
                    <span className={look}>{inner}</span>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </div>
  );
}

/** How full something is, as a flat bar. share goes from 0 to 1. */
export function Bar({ share, label, color = colors.plain }: { share: number; label: string; color?: string }) {
  const percent = Math.round(Math.min(1, Math.max(0, share)) * 100);
  return (
    <div role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent} className="h-1.5 overflow-hidden rounded-full bg-hover">
      <div className="h-full rounded-full" style={{ width: `${percent}%`, background: color }} />
    </div>
  );
}

/** A number from 0 to 100 on half a circle. */
export function Meter({ value, label, color }: { value: number; label: string; color: string }) {
  const long = Math.PI * 40;
  return (
    <svg viewBox="0 0 100 58" role="img" aria-label={`${label}: ${value} of 100`} className="h-full max-h-[130px] w-full min-w-0">
      <path d="M10,50A40,40 0 0 1 90,50" fill="none" stroke="var(--color-line)" strokeWidth={9} strokeLinecap="round" />
      {value > 0 && <path d="M10,50A40,40 0 0 1 90,50" fill="none" stroke={color} strokeWidth={9} strokeLinecap="round" strokeDasharray={`${(long * Math.min(100, value)) / 100} ${long * 2}`} />}
      <text x={50} y={46} textAnchor="middle" fontSize={22} fontWeight={600} fill="var(--color-ink)">
        {value}
      </text>
      <text x={50} y={56} textAnchor="middle" fontSize={6.5} fill="var(--color-soft)">
        of 100
      </text>
    </svg>
  );
}
