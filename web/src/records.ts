// Records of a DNS zone, as the configuration has them and as the page shows them.

export const bare = (s: unknown) => String(s ?? "").trim().replace(/\.$/, "");
export const same = (a: unknown, b: unknown) => bare(a).toLowerCase() === bare(b).toLowerCase();

export type Entry = { name: string; ttl?: number; type: string; data: string };
const pointing = ["CNAME", "NS", "MX", "SRV", "PTR", "DNAME"]; // their last word is a name

/** A name as it stands in a zone: without the zone, and @ for the zone itself. */
function inZone(name: string, zone: string) {
  const n = bare(name);
  const z = bare(zone).toLowerCase();
  if (n.toLowerCase() === z) return "@";
  return n.toLowerCase().endsWith(`.${z}`) ? n.slice(0, -z.length - 1) : `${n}.`;
}
/** The whole name. Inside a zone, a name with a dot at its end is whole already. */
export function wholeName(name: string, zone: string) {
  const n = name.trim();
  if (n === "@" || !n) return `${bare(zone)}.`;
  if (n.endsWith(".")) return n;
  return same(n, zone) || n.toLowerCase().endsWith(`.${bare(zone).toLowerCase()}`) ? `${n}.` : `${n}.${bare(zone)}.`;
}
/** Where a record points to. With a dot inside it is the whole name, as writeRecord expects. */
function targetIn(name: string, zone: string) {
  const n = inZone(name, zone);
  return n.includes(".") && !n.endsWith(".") ? `${bare(name)}.` : n;
}
export function readRecord(line: string, zone: string): Entry {
  const m = /^(\S+)\s+(\d+)\s+(?:IN\s+)?(\S+)\s+([\s\S]*)$/.exec(line.trim());
  if (!m) return { name: line, type: "", data: "" };
  const [, name = "", ttl, type = "", data = ""] = m;
  const words = data.split(/\s+/);
  const one = type === "TXT" && /^"((?:[^"\\]|\\.)*)"$/.exec(data);
  return {
    name: inZone(name, zone),
    ttl: Number(ttl),
    type,
    data: pointing.includes(type) && words.at(-1) !== "." ? [...words.slice(0, -1), targetIn(words.at(-1)!, zone)].join(" ") : one ? one[1]!.replace(/\\(["\\])/g, "$1") : data,
  };
}
export function writeRecord(r: Entry, zone: string, ttl: number) {
  const data = r.data.trim();
  const words = data.split(/\s+/);
  const last = words.at(-1)!;
  // A target such as mail.other.example is another domain, and one such as mail is in this zone.
  const target = last === "." || last.endsWith(".") ? last : last.includes(".") ? `${last}.` : wholeName(last, zone);
  const out = pointing.includes(r.type) ? [...words.slice(0, -1), target].join(" ") : r.type === "TXT" && !data.startsWith('"') ? (data.match(/[\s\S]{1,250}/g) ?? [""]).map((t) => `"${t.replace(/(["\\])/g, "\\$1")}"`).join(" ") : data;
  return `${wholeName(r.name, zone)} ${r.ttl ?? ttl} ${r.type} ${out}`;
}
