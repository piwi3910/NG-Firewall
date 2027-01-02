import rules from "../../internal/model/weak.json" with { type: "json" };
import type { Config } from "./api";

/** The list of weak encryption that the firewall has too, see internal/model/weak.go, which says what the values mean. */
type Rule = { setting: string; values: string[]; when?: Record<string, string[]>; proxied?: boolean; says: string; better: string; note?: boolean };
type Item = Record<string, unknown>;

const inside = /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1?$|f[cd]|fe[89ab])/i;

/** Whether a host is on the internet, as far as its name or address tells. */
function isPublic(given: string, config?: Config): boolean {
  const object = config?.addresses?.find((a) => a.name === given)?.values?.[0];
  const host = (object ?? given).replace(/^\[(.*)\](:\d+)?$/, "$1").replace(/^([^:]*):\d+$/, "$1").replace(/\.$/, "").toLowerCase();
  if (/^[\d.]+$/.test(host) || host.includes(":")) return host.includes(":") ? !inside.test(host) : /^\d+(\.\d+){3}$/.test(host) && !inside.test(host);
  return host.includes(".") && !/\.(local|lan|internal|home\.arpa|localdomain)$/.test(host);
}

function matches(value: unknown, wanted: string[], config?: Config): boolean {
  if (Array.isArray(value)) return value.length ? value.some((v) => matches(v, wanted, config)) : wanted.includes("");
  const s = value === undefined || value === null || value === false ? "" : String(value);
  return wanted.some((w) => {
    if (w === "*") return s !== "";
    if (w === "http") return /^http:\/\//i.test(s);
    if (w === "http-public") return /^http:\/\/[^/]/i.test(s) && isPublic(s.slice(7).split(/[/?#]/)[0]!, config);
    if (w === "public") return s !== "" && isPublic(s, config);
    return s === w;
  });
}

// Some forms have another field for a setting. That for VPNs has one for the type and the role.
const fields: Record<string, string> = { "ipsec.role": "kind", "kubernetes.container": "container" };
const on = (i: Item) => !i.disabled && i.state !== "off";

function deep(v: unknown, keys: string[]): unknown {
  if (!keys.length) return v;
  if (Array.isArray(v)) return (v as Item[]).filter(on).map((e) => deep(e, keys));
  return deep((v as Item | undefined)?.[keys[0]!], keys.slice(1));
}
const at = (item: Item, key: string) => item[fields[key] ?? ""] ?? item[key] ?? deep(item, key.split("."));

/** Whether the firewall reads the traffic for a pool of servers, as far as it is known. One that nothing uses yet can get such traffic. */
function proxied(pool: unknown, c?: Config): boolean {
  const policies = [...(c?.policies ?? []), ...(c?.ruleSets ?? []).flatMap((s) => s.policies)].filter((p) => !p.disabled && p.sendTo?.pool === pool);
  const proxies = (c?.reverseProxies ?? []).filter((r) => r.pool === pool || r.routes?.some((x) => !x.disabled && x.pool === pool));
  if (!pool || (!policies.length && !proxies.length)) return true;
  return proxies.some((r) => r.mode !== "tls-passthrough") || policies.some((p) => (p.sendTo!.mode ? ["https", "http", "tls"].includes(p.sendTo!.mode) : Boolean(p.sendTo!.certificate)));
}

// The forms for VPNs are flat and leave out the part that names the type.
const flat = (setting: string) => setting.replace(/^interfaces\.(wireguard|ipsec|openvpn)\./, "interfaces.");

/** What is weak about the value of a setting, such as backups.type, in the entry item. */
export function weakness(setting: string, value: unknown, item: Item, config?: Config): { text: string; note: boolean } | undefined {
  const r = (rules as Rule[]).find((r) => (r.setting === setting || flat(r.setting) === setting) && matches(value, r.values, config) && Object.entries(r.when ?? {}).every(([k, v]) => matches(at(item, k), v, config)) && (!r.proxied || proxied(item.name, config)));
  return r && { text: `${r.says} ${r.better}`, note: Boolean(r.note) };
}
