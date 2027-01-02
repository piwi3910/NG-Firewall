/** What goes from a name in the first column over one in the second to one in the third. */
export type Path = { names: [string, string, string]; value: number };
export type Box = { name: string; column: number; /** How many names it stands for, when it is not one. */ rest?: number; value: number; y: number; height: number };
export type Band = { from: string; to: string; column: number; /** The middle name, which gives the colour. */ middle: string; value: number; y0: number; y1: number; height: number };

/** Stands for all that have no box of their own. No device is called like this. */
export const others = "\0others";

/** Room for the name next to a box. */
const line = 18;

/**
 * Lays out a flow diagram of three columns. Each box is as high as its share, and the
 * smallest of a column become one. before has the names of each column as they were, from top to
 * bottom: speeds change all the time, and boxes that are about as large keep their places.
 */
export function sankey(paths: Path[], height: number, most: number, before: string[][] = []): { boxes: Box[]; bands: Band[]; order: string[][] } {
  const total = paths.reduce((n, p) => n + p.value, 0);
  if (total <= 0) return { boxes: [], bands: [], order: [[], [], []] };
  const columns = [0, 1, 2].map((c) => {
    const sums = new Map<string, number>();
    for (const p of paths) sums.set(p.names[c]!, (sums.get(p.names[c]!) ?? 0) + p.value);
    const size = (v: number) => Math.round(Math.log2(v));
    const place = (n: string) => (before[c]?.includes(n) ? before[c]!.indexOf(n) : Infinity);
    const large = [...sums].sort((a, b) => b[1] - a[1]);
    // One more than fits costs as much room as the box for all others.
    const shown = large.length > most ? large.slice(0, most - 1) : large;
    const rest = large.slice(shown.length);
    shown.sort((a, b) => size(b[1]) - size(a[1]) || (place(a[0]) === place(b[0]) ? b[1] - a[1] : place(a[0]) - place(b[0])));
    return { names: shown, rest };
  });
  const named = columns.map((c) => new Set(c.names.map(([n]) => n)));
  const of = (p: Path, c: number) => (named[c]!.has(p.names[c]!) ? p.names[c]! : others);
  // All columns share one scale, so the fullest one decides. Small boxes still need a line for their name.
  const fits = (scale: number) => columns.every(({ names, rest }) => {
    const values = [...names.map(([, v]) => v), ...(rest.length ? [rest.reduce((n, [, v]) => n + v, 0)] : [])];
    return values.reduce((n, v) => n + Math.max(line, v * scale + 6), 0) <= height;
  });
  let [low, high] = [0, height / total];
  for (let i = 0; i < 24; i++) {
    const half = (low + high) / 2;
    if (fits(half)) low = half;
    else high = half;
  }
  const scale = low;
  const boxes: Box[] = [];
  columns.forEach(({ names, rest }, column) => {
    const all: Omit<Box, "y" | "height">[] = names.map(([name, value]) => ({ name, column, value }));
    if (rest.length) all.push({ name: others, column, rest: rest.length, value: rest.reduce((n, [, v]) => n + v, 0) });
    const room = all.map((b) => Math.max(line, b.value * scale + 6));
    const gap = Math.min(18, (height - room.reduce((a, b) => a + b, 0)) / Math.max(1, all.length - 1));
    let y = (height - room.reduce((a, b) => a + b, 0) - gap * (all.length - 1)) / 2;
    all.forEach((b, i) => {
      const h = Math.max(2, b.value * scale);
      boxes.push({ ...b, y: y + (room[i]! - h) / 2, height: h });
      y += room[i]! + gap;
    });
  });
  const bands: Band[] = [];
  for (const column of [0, 1]) {
    const sums = new Map<string, { from: string; to: string; value: number }>();
    for (const p of paths) {
      const [from, to] = [of(p, column), of(p, column + 1)];
      const k = JSON.stringify([from, to]);
      sums.set(k, { from, to, value: (sums.get(k)?.value ?? 0) + p.value });
    }
    const side = (c: number) => new Map(boxes.filter((b) => b.column === c).map((b, i) => [b.name, { at: i, y: b.y, each: b.height / b.value }]));
    const [left, right] = [side(column), side(column + 1)];
    const list = [...sums.values()].map((s) => ({ ...s, l: left.get(s.from)!, r: right.get(s.to)! }));
    const out = list.map((s) => ({ from: s.from, to: s.to, column, middle: column ? s.from : s.to, value: s.value, y0: 0, y1: 0, height: s.value * scale }));
    // Bands leave and arrive in the order of their other ends, so that they cross as little as possible.
    for (const i of [...list.keys()].sort((a, b) => list[a]!.l.at - list[b]!.l.at || list[a]!.r.at - list[b]!.r.at)) {
      out[i]!.y0 = list[i]!.l.y + (list[i]!.value * list[i]!.l.each) / 2;
      list[i]!.l.y += list[i]!.value * list[i]!.l.each;
    }
    for (const i of [...list.keys()].sort((a, b) => list[a]!.r.at - list[b]!.r.at || list[a]!.l.at - list[b]!.l.at)) {
      out[i]!.y1 = list[i]!.r.y + (list[i]!.value * list[i]!.r.each) / 2;
      list[i]!.r.y += list[i]!.value * list[i]!.r.each;
    }
    bands.push(...out);
  }
  return { boxes, bands, order: columns.map((c) => c.names.map(([n]) => n)) };
}
