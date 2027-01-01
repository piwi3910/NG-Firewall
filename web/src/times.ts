/** What a time range means in words and on which days it holds. The same rules as internal/model/times.go. */
export type Period = { name: string; days?: string[]; weeks?: string[]; monthDays?: string[]; months?: string[]; dates?: string[]; start?: string; end?: string };

export const week = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"];
export const weeks = ["first", "second", "third", "fourth", "last"];
export const months = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];
export const big = (s: string) => s[0]!.toUpperCase() + s.slice(1);
export const short = (s: string) => big(s).slice(0, 3);

const dayLength = 86400_000;
/** Days are moments at midnight UTC here, whatever the time zone of the firewall is. */
export const iso = (day: number) => new Date(day).toISOString().slice(0, 10);
export const dayOf = (date: string) => Date.parse(`${date}T00:00:00Z`);
export const later = (day: number, n: number) => day + n * dayLength;

/** The day and the clock in a time zone. */
export function today(zone?: string) {
  const now = new Date();
  let text;
  try {
    text = now.toLocaleString("sv-SE", { timeZone: zone || "UTC" });
  } catch {
    text = now.toISOString().replace("T", " ");
  }
  return { day: dayOf(text.slice(0, 10)), clock: text.slice(11, 16) };
}

/** Whether a period begins on a day. */
export function starts(p: Period, day: number) {
  if (p.dates) return p.dates.includes(iso(day));
  const d = new Date(day);
  const n = d.getUTCDate();
  const month = d.getUTCMonth();
  const has = (l: string[] | undefined, ...v: (string | undefined | false)[]) => !l?.length || v.some((x) => x && l.includes(x));
  return (
    has(p.monthDays, String(n), new Date(later(day, 1)).getUTCDate() === 1 && "last") &&
    has(p.months, months[month]) &&
    has(p.days, week[(d.getUTCDay() + 6) % 7]) &&
    has(p.weeks, n <= 28 && weeks[Math.floor((n - 1) / 7)], new Date(later(day, 7)).getUTCMonth() !== month && "last")
  );
}

const overnight = (p: Period) => Boolean(p.end) && p.end! <= (p.start || "00:00");
export const hours = (p: Period) => (p.start || p.end ? `${p.start || "00:00"} to ${p.end || "24:00"}${overnight(p) ? " the next day" : ""}` : "all day");
export const date = (day: number, form: Intl.DateTimeFormatOptions = { weekday: "short", day: "numeric", month: "short", year: "numeric" }) => new Date(day).toLocaleDateString(undefined, { ...form, timeZone: "UTC" });

/** The next days on which any of the periods begins, with its hours. */
export function ahead(periods: Period[], zone: string | undefined, count: number) {
  const now = today(zone);
  const out: { day: number; hours: string }[] = [];
  for (let i = 0; i <= 4 * 366 && out.length < count; i++) {
    const day = later(now.day, i);
    for (const p of periods) {
      const over = i === 0 && p.end && !overnight(p) && p.end <= now.clock;
      if (!over && starts(p, day)) out.push({ day, hours: hours(p) });
    }
  }
  return out.slice(0, count);
}

const and = (l: string[]) => (l.length > 1 ? `${l.slice(0, -1).join(", ")} and ${l.at(-1)}` : (l[0] ?? ""));
const ordered = (l: string[] | undefined, all: string[]) => all.filter((x) => l?.includes(x));
const nth = (d: string) => (d === "last" ? "last day" : `${d}${/^1[123]$/.test(d) ? "th" : (["th", "st", "nd", "rd"][Number(d) % 10] ?? "th")}`);

/** On which days a period begins, such as "every third Friday". */
export function words(p: Period) {
  if (p.dates) {
    const l = [...p.dates].sort();
    return l.length ? and([...l.slice(0, 4).map((d) => date(dayOf(d), { day: "numeric", month: "short", year: "numeric" })), ...(l.length > 4 ? [`${l.length - 4} more`] : [])]) : "no date yet";
  }
  const days = ordered(p.days, week);
  const at = days.map((d) => week.indexOf(d));
  const run = days.length > 2 && at.at(-1)! - at[0]! === at.length - 1;
  const named = !days.length || days.length === 7 ? "" : run ? `${short(days[0]!)} to ${short(days.at(-1)!)}` : and(days.map(days.length > 1 ? short : big));
  const of = p.months?.length ? and(ordered(p.months, months).map(short)) : "";
  const each = of ? ` in ${of}` : " of the month";
  if (p.weeks?.length) return `every ${and(ordered(p.weeks, weeks))} ${named || "day"}${each}`;
  if (p.monthDays?.length) return `${named ? `${named} that is ` : ""}the ${and([...p.monthDays].sort((a, b) => (Number(a) || 32) - (Number(b) || 32)).map(nth))}${each}`;
  return (named || "every day") + (of ? ` in ${of}` : "");
}
