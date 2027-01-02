import type { ReactNode } from "react";
import { Link } from "react-router";
import { type About, Help } from "./help";
import { Tag } from "./ui";

export type Range = "hour" | "day" | "week" | "month";
export const ranges: { value: Range; label: string; /** Minutes, for the log. */ back: string }[] = [
  { value: "hour", label: "Hour", back: "60" },
  { value: "day", label: "Day", back: "1440" },
  { value: "week", label: "Week", back: "10080" },
  { value: "month", label: "Month", back: "44640" },
];
const rangeKey = "kvguard-overview-range";
export const storedRange = (): Range => {
  try {
    return ranges.find((r) => r.value === localStorage.getItem(rangeKey))?.value ?? "hour";
  } catch {
    return "hour";
  }
};

export const storeRange = (v: Range) => {
  try {
    localStorage.setItem(rangeKey, v);
  } catch {
    // It lasts until the page is loaded again.
  }
};

export function Tile({ label, value, about, share, children, to }: { label: string; value: string; about?: ReactNode; /** From 0 to 1, to warn. */ share?: number; children?: ReactNode; to?: string }) {
  const full = share !== undefined && share > 0.9;
  return (
    <section className="az-card relative min-w-0 px-4 pt-2.5 pb-2">
      <h2 className="text-xs text-soft">
        {to ? (
          <Link to={to} className="text-soft! after:absolute after:inset-0 hover:underline">
            {label}
          </Link>
        ) : (
          label
        )}
      </h2>
      <p className="mt-0.5 flex items-baseline gap-2 text-lg font-semibold tracking-[-0.02em] whitespace-nowrap tabular-nums">
        {value} {full && <Tag tone="bad">almost full</Tag>}
        <span className="truncate text-xs font-normal tracking-normal text-soft">{about}</span>
      </p>
      <div className="mt-1">{children}</div>
    </section>
  );
}

export function Part({ title, about, children, more, className = "" }: { title: string; /** Behind a question mark at the title. */ about?: About; children: ReactNode; more?: ReactNode; className?: string }) {
  return (
    <section className={`az-card flex min-w-0 flex-col ${className}`}>
      <header className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 border-b border-line px-4 py-2">
        <h2 className="flex items-center gap-1.5 text-sm font-semibold">
          {title} {about && <Help title={title} about={about} />}
        </h2>
        {more}
      </header>
      <div className="min-h-0 flex-1">{children}</div>
    </section>
  );
}
