/** The language of searches, as the firewall understands it. See internal/search. */

/** Separates words at spaces outside of quotation marks. */
export const words = (search: string): string[] => search.match(/(?:"[^"]*"?|[^\s"])+/g) ?? [];

const quoted = (v: string) => (/[\s,()]|^(or|and|not)$/i.test(v) ? `"${v.replaceAll('"', "")}"` : v);

/** Asks for a value in one field, or leaves it out. */
export const word = (field: string, value: string, not = false) => `${not ? "-" : ""}${field}:${quoted(value)}`;

/** One word taken apart. Without a field, it is looked for everywhere. */
export type Part = { not: boolean; field?: string; values: string[] };

export function part(w: string): Part {
  const not = w.length > 1 && w.startsWith("-");
  const [, field, rest] = /^([a-z]+):(.+)$/.exec(not ? w.slice(1) : w) ?? [];
  if (!field || !rest) return { not, values: [(not ? w.slice(1) : w).replaceAll('"', "")] };
  return { not, field, values: (rest.match(/(?:"[^"]*"?|[^,"])+/g) ?? []).map((v) => v.replaceAll('"', "")) };
}

const text = ({ not, field, values }: Part) => `${not ? "-" : ""}${field ? `${field}:` : ""}${values.map(quoted).join(",")}`;

/**
 * The words of a search in groups, of which one has to fit. All words of a
 * group have to. null when it has brackets, which groups cannot show.
 */
export function groups(search: string): string[][] | null {
  const out: string[][] = [[]];
  let not = false;
  for (const w of words(search)) {
    if (/^-?\(|^[^"(]*\)$/.test(w)) return null;
    if (/^or$/i.test(w)) out.push([]);
    else if (/^not$/i.test(w)) not = !not;
    else if (!/^and$/i.test(w)) {
      out.at(-1)!.push(!not ? w : w.length > 1 && w.startsWith("-") ? w.slice(1) : `-${w}`);
      not = false;
    }
  }
  return out.filter((g, i) => g.length > 0 || (i === 0 && out.length === 1));
}

export const grouped = (gs: string[][]) => gs.filter((g) => g.length > 0).map((g) => g.join(" ")).join(" or ");

/** What a group asks for in a field: these values, or all but these. */
export const values = (group: string[], field: string, not: boolean) => group.map(part).filter((p) => p.field === field && p.not === not).flatMap((p) => p.values);

/** Replaces what a group asks for in a field, at the place where it was. */
export function withValues(group: string[], field: string, vs: string[], not: boolean): string[] {
  const mine = (w: string) => {
    const p = part(w);
    return p.field === field && p.not === not;
  };
  const at = group.findIndex(mine);
  const rest = group.filter((w) => !mine(w));
  if (vs.length > 0) rest.splice(at < 0 ? rest.length : at, 0, text({ not, field, values: [...new Set(vs)] }));
  return rest;
}

/** Both searches have to fit. */
export function both(a: string | undefined, b: string | undefined) {
  const wrap = (s: string) => ((groups(s)?.length ?? 2) > 1 ? `(${s})` : s);
  return !a || !b ? a || b || "" : `${wrap(a)} ${wrap(b)}`;
}

/** Whether all that is found has to fit a word. */
export function asks(search: string, w: string) {
  const p = part(w);
  return !!groups(search)?.every((g) => (p.field ? values(g, p.field, p.not).includes(p.values[0]!) : g.includes(w)));
}

/** Adds a value to what is asked for, or takes it away when it is there. The opposite goes in both cases. */
export function toggle(search: string, w: string) {
  const gs = groups(search);
  if (!gs) return both(search, w);
  const p = part(w);
  const on = asks(search, w);
  return grouped(
    gs.map((g) => {
      if (!p.field) return on ? g.filter((x) => x !== w) : [...g, w];
      const v = p.values[0]!;
      const rest = withValues(g, p.field, values(g, p.field, !p.not).filter((x) => x !== v), !p.not);
      const now = values(g, p.field, p.not).filter((x) => x !== v);
      return withValues(rest, p.field, on ? now : [...now, v], p.not);
    }),
  );
}

export const logPage = (search: string, back?: string) => `/log?${new URLSearchParams({ ...(search && { search }), ...(back && { back }) })}`;
