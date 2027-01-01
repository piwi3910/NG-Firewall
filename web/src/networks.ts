import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { client, type Config, take, useWholeDraft } from "./api";
import { inNetwork, type Network, parseIp, parseNetwork } from "./addr";
import type { Item } from "./form";
import { addressNamed, readyMade, singles } from "./known";
import type { Option } from "./making";
import type { components } from "./schema";
import { scope } from "./scope";

type Known = components["schemas"]["KnownNetwork"];
type Use = components["schemas"]["AddressUse"];
export type Net = Known & { range: Network };

/** What an address input knows about the value. */
export type Wants = {
  /**
   * address, the default, is one of a device. network is a whole network. own is an address of this firewall.
   * new is an address with its length for a new network of this firewall, and pool a new network without one.
   */
  take?: "address" | "network" | "own" | "new" | "pool";
  /** The networks it must be in, such as those of the chosen interface. around is the entry that holds a list of entries. Without it, any network will do. */
  from?: (n: Net, item: Item, around: Item) => boolean;
  /** Nobody may have the address yet. */
  free?: boolean;
  /** One end of a DHCP range. */
  end?: "start" | "end";
  /** Only this kind of address. */
  only?: "ipv4" | "ipv6";
};

/** From the interface that the entry, or the one around it, names. */
export const ofInterface = (n: Net, item: Item, around: Item) => n.interface !== undefined && n.interface === (item.interface ?? around.interface);

/** The networks of the interfaces and of the address plan, with who uses them. */
export function useNetworks(enabled = true) {
  const revision = useWholeDraft().data?.revision;
  const query = (ask: boolean) => ({ queryKey: ["networks", revision, ask], queryFn: () => take(client.GET("/status/networks", { params: { query: { ask } } })), staleTime: 10000, placeholderData: <T,>(old: T) => old });
  const quick = useQuery({ ...query(false), enabled });
  // Asking the devices takes a second. What is free is only offered after that.
  const asked = useQuery({ ...query(true), enabled: enabled && scope.kind !== "shared" });
  // An answer about an older draft can have networks that are gone by now.
  const current = asked.data && !asked.isPlaceholderData;
  const data = current ? asked.data : quick.data;
  const all = (data?.networks ?? []).flatMap((given): Net[] => {
    const n = current || asked.isError || scope.kind === "shared" ? given : { ...given, free: undefined };
    const range = parseNetwork(n.prefix);
    // A shared configuration is for other firewalls. They have the address plan in common, but not the interfaces.
    if (!range || (scope.kind === "shared" && !n.subnet)) return [];
    return [scope.kind === "shared" ? { ...n, range, interface: undefined, address: undefined, uses: [] } : { ...n, range }];
  });
  return { networks: all, unused: scope.kind === "shared" ? undefined : data?.unused };
}

/** The device that has an IPv4 address now. The network itself is asked, once the typing stops. */
export function useDevice(address?: string, iface?: string) {
  const [settled, setSettled] = useState<string>();
  useEffect(() => {
    const t = setTimeout(() => setSettled(address), 400);
    return () => clearTimeout(t);
  }, [address]);
  const ip = parseIp(settled ?? "");
  const { data } = useQuery({
    queryKey: ["address-user", settled, iface],
    queryFn: () => take(client.GET("/status/address-user", { params: { query: { address: settled!, interface: iface } } })),
    enabled: settled === address && ip !== undefined && ip !== null && !ip.six && scope.kind !== "shared",
    staleTime: 10000,
    retry: false,
  });
  return settled === address && data?.mac ? { mac: data.mac, name: data.name } : undefined;
}

const kinds: Partial<Record<Use["kind"], string>> = {
  allocation: "address plan", gateway: "the firewall", interface: "this firewall", reservation: "DHCP reservation", container: "container", "virtual-machine": "virtual machine", vpn: "VPN", device: "device", lease: "DHCP lease", seen: "seen on the network",
};

/** Words for a network in a menu. */
export const networkName = (n: Net) => [n.subnet, n.interface].filter(Boolean).join(", ");

/** The name of a device, which is not its hardware address. */
const nameOf = (u: Use) => (u.kind === "seen" || u.name === u.mac ? `device ${u.mac}` : u.name);

/** Who has an address, as far as the firewall knows. */
export function usersOf(n: Net, address: string) {
  const ip = parseIp(address);
  return ip
    ? n.uses.filter((u) => {
        if (u.kind === "network" || u.kind === "subnet" || u.kind === "route") return false;
        const [from, to] = u.address.split("-").map(parseIp) as [ReturnType<typeof parseIp>, ReturnType<typeof parseIp> | undefined];
        return from && from.six === ip.six && ip.n >= from.n && ip.n <= (to ?? from).n;
      })
    : [];
}

export const useWords = (u: Use) => (u.kind === "dhcp" ? `the DHCP range of ${u.name}` : `${nameOf(u)} (${kinds[u.kind] ?? u.kind})`);

/** Devices with an address of their own in a network. */
function devices(n: Net): Option[] {
  return n.uses
    .filter((u) => parseIp(u.address) && ["reservation", "container", "virtual-machine", "device", "lease", "seen"].includes(u.kind))
    .map((u) => ({ value: u.address, label: `${u.address}  ${nameOf(u)}`, group: `Devices in ${n.prefix}` }));
}

/** What to offer for an input. named are names that can stand for an address there, if any. */
export function offers(wants: Wants, networks: Net[], unused: string | undefined, named: Option[], config: Config): Option[] {
  const way = wants.take ?? "address";
  const out: Option[] = [];
  const names = new Set(named.map((o) => o.value));
  const usable = networks.filter((n) => !wants.only || n.range.six === (wants.only === "ipv6"));
  const planned = (n: Net): Option[] =>
    (config.allocations ?? [])
      .filter((a) => inNetwork(n.range, parseIp(a.address)) && (names.has(a.name) || !wants.free)) // a planned one is taken, except under its name
      .map((a) => ({ value: names.has(a.name) ? a.name : a.address, label: `${a.address}  ${a.name}`, group: "Address plan" }));
  if (way === "address") {
    for (const n of usable) {
      if (wants.end) {
        if (n.dhcp) out.push({ value: n.dhcp[wants.end], label: `${n.dhcp[wants.end]}  ${n.dhcp.planned ?? "proposed"}`, group: n.dhcp.planned ? "Address plan" : "Free" });
        continue;
      }
      if (wants.free && n.free) out.push({ value: n.free, label: n.learned ? `${n.free}  free now${usable.length > 1 ? ` in ${networkName(n)}` : ""}, but the router there can give it away` : `${n.free}  lowest free address${usable.length > 1 ? ` in ${networkName(n)}` : ""}`, group: "Free" });
      out.push(...planned(n));
      if (!wants.free) out.push(...devices(n));
    }
  } else if (way === "network") {
    // Names of the plan stand for their networks already, and follow when those change.
    for (const n of usable) if (!n.learned && !(n.subnet && names.has(n.subnet))) out.push({ value: n.prefix, label: `${n.prefix}  ${networkName(n)}`, group: "Networks here" });
  } else if (way === "own") {
    for (const n of usable) if (n.address && !n.learned) out.push({ value: n.address, label: `${n.address}  ${n.interface}`, group: "This firewall" });
  } else {
    for (const n of usable) if (way === "pool" && n.subnet && !n.interface) out.push({ value: n.prefix, label: `${n.prefix}  ${n.subnet}`, group: "Address plan" });
    if (unused && wants.only !== "ipv6") {
      const net = parseNetwork(unused);
      out.push({ value: way === "pool" && net ? `${net.fixed}0/${net.bits}` : unused, label: `${way === "pool" && net ? `${net.fixed}0/${net.bits}` : unused}  nothing uses this network`, group: "Free" });
    }
  }
  // Of the names, those that cannot be one address in these networks would only be in the way.
  const fits = (o: Option) => {
    if (way !== "address") return true;
    if (o.group === "Address plan") return false; // those that fit are there already
    // Of the ready-made ones, only servers on the internet can stand for an address.
    if (o.group === readyMade && (wants.free || wants.from || !singles(config, addressNamed(config, o.value)))) return false;
    const values = config.addresses.find((a) => a.name === o.value)?.values;
    return !wants.from || !values || (values.length === 1 && networks.some((n) => inNetwork(n.range, parseIp(values[0]!))));
  };
  const known = new Set<string>();
  return [...out, ...named.filter(fits)].filter((o) => !known.has(o.value) && known.add(o.value));
}
