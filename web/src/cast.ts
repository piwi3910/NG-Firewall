/** What a recording of a terminal says: text on the screen, or a new size of it. */
export type Mark = { at: number; text?: string; size?: [number, number] };
export type Cast = { columns: number; rows: number; command?: string; marks: Mark[] };

/** Reads one line after the first of an asciicast. What is typed and what is unknown is left out. */
export function mark(line: string): Mark | undefined {
  let x: unknown;
  try {
    x = JSON.parse(line);
  } catch {
    return undefined; // the file ends in the middle of it
  }
  if (!Array.isArray(x) || typeof x[0] !== "number" || typeof x[2] !== "string") return undefined;
  if (x[1] === "o") return { at: x[0], text: x[2] };
  const size = x[1] === "r" && /^(\d+)x(\d+)$/.exec(x[2]);
  return size ? { at: x[0], size: [Number(size[1]), Number(size[2])] } : undefined;
}

/** Reads the first line. */
export function head(line: string): Cast {
  const h = JSON.parse(line) as { width?: number; height?: number; command?: string };
  return { columns: h.width || 80, rows: h.height || 24, command: h.command, marks: [] };
}

/** Takes an asciicast in pieces, as they come from the network, and hands over its parts. */
export function reader(onHead: (c: Cast) => void, onMark: (m: Mark) => void) {
  let rest = "";
  let first = true;
  return (piece: string) => {
    const lines = (rest + piece).split("\n");
    rest = lines.pop()!;
    for (const l of lines) {
      if (first) onHead(head(l));
      else {
        const m = mark(l);
        if (m) onMark(m);
      }
      first = false;
    }
  };
}

/** Shortens pauses, so that nobody waits while nothing happens. */
export function shorten(marks: Mark[], longest: number): Mark[] {
  let was = 0;
  let at = 0;
  return marks.map((m) => {
    at += Math.min(Math.max(0, m.at - was), longest);
    was = m.at;
    return { ...m, at };
  });
}
