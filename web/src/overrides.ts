import type { Config } from "./api";

export type Override = NonNullable<NonNullable<Config["threatBlocking"]>["overrides"]>[number];

const columns = ["value", "action", "lists", "reason", "until", "by", "added"] as const;

/** Entries as a table that programs for tables open. */
export function toCsv(list: Override[]) {
  // Such a program would run a value that begins like a formula.
  const cell = (v: unknown) => `"${String(v ?? "").replaceAll('"', '""').replace(/^(?=[=+\-@\t\r])/, "'")}"`;
  return [columns, ...list.map((o) => columns.map((k) => (k === "lists" ? (o.lists ?? []).join(" ") : o[k])))].map((l) => l.map(cell).join(",")).join("\r\n");
}

/** The cells of a line, which can have quotes. */
function cells(line: string) {
  const out: string[] = [];
  let cell = "";
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quoted) {
      if (c !== '"') cell += c;
      else if (line[i + 1] === '"') cell += line[i++];
      else quoted = false;
    } else if (c === '"') quoted = true;
    else if (c === "," || c === ";") out.push(cell), (cell = "");
    else cell += c;
  }
  return [...out, cell].map((v) => v.trim().replace(/^'(?=[=+\-@])/, ""));
}

const domain = /^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;
const four = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const host = (v: string) => four.test(v) || (/^[0-9a-f:.]+$/i.test(v) && (v.match(/:/g)?.length ?? 0) >= 2);

/** An address, network, range or domain as the firewall writes it, or nothing. */
export function indicator(text: string) {
  const v = text.trim().toLowerCase().replaceAll("[.]", ".");
  const [from = "", to, ...rest] = v.split("-");
  if (to !== undefined && !rest.length && host(from.trim()) && host(to.trim())) return `${from.trim()}-${to.trim()}`;
  const [a = "", size, ...more] = v.split("/");
  if (host(a) && !more.length && (size === undefined || (/^\d{1,3}$/.test(size) && Number(size) <= (a.includes(":") ? 128 : 32)))) return v;
  // Lists write a domain with all below it in different ways. Here that is always so.
  const d = v.replace(/^(\|\||\*\.|\.)/, "").replace(/(\^|\.)$/, "");
  return domain.test(d) ? d : undefined;
}

/**
 * Reads entries: a file that was exported here, one entry in each line with a
 * remark after #, or a hosts file. skipped are the lines that are none of these.
 */
export function fromText(text: string, action: Override["action"]) {
  const list: Override[] = [];
  const skipped: string[] = [];
  let head: string[] | undefined;
  for (const raw of text.replace(/^\uFEFF/, "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || /^(#|!|\/\/)/.test(line)) continue;
    const row = cells(line);
    if (!head && !list.length && row[0]?.toLowerCase() === "value") {
      head = row.map((c) => c.toLowerCase());
      continue;
    }
    let o: Override | undefined;
    if (head) {
      const get = (k: string) => row[head!.indexOf(k)] || undefined;
      const value = indicator(get("value") ?? "");
      const time = (k: string) => (Number.isNaN(Date.parse(get(k) ?? "")) ? undefined : new Date(get(k)!).toISOString());
      const own = get("action")?.toLowerCase();
      if (value) o = { value, action: own === "allow" || own === "block" ? own : action, lists: get("lists")?.split(/\s+/), reason: get("reason"), until: time("until"), by: get("by"), added: time("added") };
    } else {
      const [before = "", ...remark] = line.split("#");
      const words = before.trim().split(/[\s,;]+/);
      const value = indicator((/^(0\.0\.0\.0|127\.0\.0\.1|::1?)$/.test(words[0] ?? "") && words[1]) || (words[0] ?? ""));
      if (value) o = { value, action, reason: remark.join("#").trim() || undefined };
    }
    if (!o) skipped.push(line);
    else if (!list.some((x) => x.value === o.value)) list.push(Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as Override);
  }
  return { list, skipped };
}
