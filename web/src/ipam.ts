import type { Config } from "./api";
import { formatIp, inNetwork, type Ip, type Network, parseIp, parseNetwork, usable } from "./addr.ts";

/** Something in IPAM under its name, which every menu of address objects offers too. */
export type Planned = { list: "subnets" | "allocations"; name: string; description?: string; /** Its prefix, address or range. */ value: string; kind: string };

const uses = { device: "IPAM host", dhcp: "IPAM DHCP pool", reserved: "IPAM reserved range" };

/** All subnets and addresses of IPAM, which are address objects by themselves. */
export const plannedIn = (c: Config): Planned[] => [
  ...(c.subnets ?? []).map((s) => ({ list: "subnets" as const, name: s.name, description: s.description, value: s.prefix, kind: "IPAM subnet" })),
  ...(c.allocations ?? []).map((a) => ({ list: "allocations" as const, name: a.name, description: a.description, value: a.address, kind: uses[a.use ?? "device"] })),
];

type Range = { six: boolean; first: bigint; last: bigint };
const inside = (n: Range, r: Range) => n.six === r.six && n.first <= r.first && n.last >= r.last;
const overlap = (a: Range, b: Range) => a.six === b.six && a.first <= b.last && b.first <= a.last;

/** An address, a range or a prefix. */
function rangeOf(value: string): Range | null {
  if (value.includes("/")) return parseNetwork(value);
  const ends = value.split("-").map((x) => parseIp(x.trim()));
  const [from, to = from] = ends;
  return ends.length < 3 && from && to && from.six === to.six && from.n <= to.n ? { six: from.six, first: from.n, last: to.n } : null;
}

/** Puts what is planned in the larger subnet around a new one into the new one, where it now belongs. */
export function claim(c: Config, name: string, range: Network, vrf = "") {
  for (const a of c.allocations ?? []) {
    const around = c.subnets?.find((s) => s.name === a.subnet);
    const larger = around && parseNetwork(around.prefix);
    if (!larger || (around.vrf ?? "") !== vrf || larger.six !== range.six || larger.bits >= range.bits) continue;
    const r = rangeOf(a.address);
    if (!r || !overlap(range, r)) continue;
    if (!inside(range, r)) throw new Error(`${a.name} (${a.address}) is only partly in ${formatIp({ six: range.six, n: range.first })}/${range.bits}. Change it in the plan first`);
    a.subnet = name;
  }
}

const privateNetworks = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"].map((p) => parseNetwork(p)!);

/** An address object that can become an entry of IPAM. Without subnet it is a subnet itself. */
export type Import = { name: string; value: string; range: Range; subnet?: string; use?: "device" | "reserved"; gateway?: string };

/** Address objects with one fixed address, range or network that fits in IPAM as it is. An object does not know its VRF, so only the global one counts. */
export function importable(c: Config): Import[] {
  const subnets = (c.subnets ?? []).flatMap((s) => {
    const range = parseNetwork(s.prefix);
    return range && !s.vrf ? [{ name: s.name, range, gateway: s.gateway ? parseIp(s.gateway) : { six: range.six, n: range.bits >= (range.six ? 127 : 31) ? range.first : range.first + 1n } }] : [];
  });
  const inVrf = new Set((c.subnets ?? []).filter((s) => s.vrf).map((s) => s.name));
  const taken = (c.allocations ?? []).flatMap((a) => (inVrf.has(a.subnet) ? [] : (rangeOf(a.address) ?? [])));
  const holds = (r: Range, ip: Ip | null) => ip !== null && ip.six === r.six && ip.n >= r.first && ip.n <= r.last;
  const out: Import[] = [];
  for (const a of c.addresses) {
    const value = a.values?.[0];
    if ((a.type ?? "static") !== "static" || a.values?.length !== 1 || !value) continue;
    const range = rangeOf(value);
    if (!range) continue;
    const network = value.includes("/") ? parseNetwork(value)! : undefined;
    if (network && network.first !== network.last) {
      if (subnets.some((s) => s.range.six === network.six && s.range.first === network.first && s.range.bits === network.bits)) continue;
      if (parseIp(value.split("/")[0]!)?.n !== network.first || ![...subnets.map((s) => s.range), ...privateNetworks].some((n) => inside(n, network))) continue;
      // The firewall has an address in it already, or takes the first one.
      const own = c.interfaces.filter((i) => !c.vrfs?.some((v) => v.interfaces?.includes(i.name))).flatMap((i) => i.addresses ?? []).find((x) => {
        const n = parseNetwork(x);
        return n && n.six === network.six && n.first === network.first && n.bits === network.bits;
      })?.split("/")[0];
      const first: Ip = { six: network.six, n: network.bits >= (network.six ? 127 : 31) ? network.first : network.first + 1n };
      const gateway = own ? parseIp(own) : first;
      if (taken.some((t) => holds(t, gateway) || (overlap(network, t) && !inside(network, t)))) continue;
      out.push({ name: a.name, value, range: network, ...(gateway && gateway.n !== first.n && { gateway: own }) });
      continue;
    }
    const around = subnets.filter((s) => inside(s.range, range)).sort((x, y) => y.range.bits - x.range.bits)[0];
    const single = range.first === range.last;
    if (!around || taken.some((t) => overlap(t, range)) || holds(range, around.gateway)) continue;
    if (subnets.some((s) => s !== around && s.range.bits > around.range.bits && overlap(s.range, range))) continue;
    if (single && !(inNetwork(around.range, { six: range.six, n: range.first }) && usable(around.range, { six: range.six, n: range.first }))) continue;
    out.push({ name: a.name, value, range, subnet: around.name, use: single ? "device" : "reserved" });
  }
  // Larger ones first, as the smaller ones then lie in them.
  return out.sort((x, y) => Number(x.subnet !== undefined) - Number(y.subnet !== undefined) || (y.range.last - y.range.first > x.range.last - x.range.first ? 1 : -1));
}

/** Moves address objects into IPAM under their names, so everything that uses them stays as it is. Those that no longer fit after others stay objects. */
export function importAll(c: Config, names: string[]) {
  for (const name of names) {
    const x = importable(c).find((i) => i.name === name);
    const a = c.addresses.find((o) => o.name === name);
    if (!x || !a) continue;
    const about = a.description ? { description: a.description } : {};
    if (x.subnet === undefined) {
      claim(c, name, parseNetwork(x.value)!);
      (c.subnets ??= []).push({ name, ...about, prefix: x.value, ...(x.gateway && { gateway: x.gateway }) });
    } else {
      // A network of one address is that address.
      const address = x.use === "device" ? formatIp({ six: x.range.six, n: x.range.first }) : x.value;
      (c.allocations ??= []).push({ name, ...about, subnet: x.subnet, address, use: x.use! });
    }
    c.addresses = c.addresses.filter((o) => o !== a);
  }
}
