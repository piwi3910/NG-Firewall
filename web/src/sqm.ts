import type { Config, Problem } from "./api";
import type { Item } from "./form";

/**
 * Bufferbloat control (SQM) is a list of its own in the configuration, shaping, with an entry per WAN interface.
 * The dialog of an interface shows the entry as settings of the interface.
 */
const keys = { sqmDownload: "downloadMbit", sqmUpload: "uploadMbit", sqmOverhead: "overhead" } as const;

const find = (c: Config, name: string) => c.shaping?.find((s) => s.interface === name);

/** What the dialog of an interface adds to it. */
export function sqmOf(c: Config, name: string): Item {
  const s = find(c, name);
  return s ? { sqm: !s.disabled || undefined, sqmDownload: s.downloadMbit || undefined, sqmUpload: s.uploadMbit || undefined, sqmOverhead: s.overhead } : {};
}

/** The interface without them. */
export const withoutSqm = ({ sqm: _, sqmDownload: _d, sqmUpload: _u, sqmOverhead: _o, ...item }: Item): Item => item;

/** Turns SQM of an interface on with these values. What values leaves out stays as it is. */
export function shapeTo(c: Config, name: string, values: { downloadMbit: number; uploadMbit: number; overhead?: number }) {
  const s = find(c, name);
  if (!s) return void (c.shaping = [...(c.shaping ?? []), { interface: name, ...values }]);
  Object.assign(s, values);
  delete s.disabled;
}

/** Stores what the dialog of an interface says. Turning it off keeps the values for the next time. */
export function saveSqm(c: Config, item: Item) {
  const name = String(item.name);
  if (item.sqm) return shapeTo(c, name, { downloadMbit: Number(item.sqmDownload ?? 0), uploadMbit: Number(item.sqmUpload ?? 0), overhead: item.sqmOverhead as number | undefined });
  const s = find(c, name);
  if (s) s.disabled = true;
}

/** A problem with SQM of an interface, as one of the input in the dialog of the interface. */
export function sqmProblem(p: Problem): Problem {
  const [list, name, key] = p.path;
  if (list !== "shaping" || !name) return p;
  return { ...p, path: ["interfaces", name, Object.entries(keys).find(([, k]) => k === key)?.[0] ?? "sqm"] };
}
