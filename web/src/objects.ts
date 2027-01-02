import type { Config } from "./api";
import { knownOptions } from "./known";
import { making, type Option } from "./making";

/** Interfaces for a menu, which shows their zone and whether they are connected. Every menu of interfaces uses it. */
export const ports = (c: Config, those: { name: string }[] = c.interfaces): Option[] => those.map((i) => ({ value: i.name, port: i.name, zone: zoneOf(c, i.name) }));
export const zoneOf = (c: Config, port: string) => c.zones.find((z) => z.interfaces.includes(port))?.name;

/** Names that can stand for a typed address: address objects with fixed contents, also ready-made ones, and the address plan. */
export const fixedObjects = making(
  (c) => [
    ...[...(c.subnets ?? []).map((s) => ({ name: s.name, is: s.prefix })), ...(c.allocations ?? []).map((a) => ({ name: a.name, is: a.address }))].map((x) => ({ value: x.name, label: `${x.is}  ${x.name}`, group: "IPAM" })),
    ...c.addresses.filter((a) => (a.type ?? "static") === "static" || a.type === "group").map((a) => ({ value: a.name, label: a.values?.length === 1 ? `${a.values[0]}  ${a.name}` : a.name, group: "Address objects" })),
    ...knownOptions(c),
  ],
  { kind: "addresses", with: { type: "static" } },
);

/** The address that a name stands for, or the address itself. */
export const ipOf = (c: Config, value: unknown): string => {
  const planned = c.allocations?.find((a) => a.name === value)?.address;
  const values = c.addresses.find((a) => a.name === value)?.values;
  return planned ?? (values?.length === 1 ? values[0]! : String(value ?? ""));
};

/** The IPv4 network of an interface, unless a router gives it one. */
export const hasNetwork = (i: Config["interfaces"][number]) => !!i.addresses?.some((a) => !a.includes(":") && !a.endsWith("/32"));

/** Interfaces whose network a virtual machine can join: cables of all kinds, but not a Wi-Fi client, whose access point knows only the client. */
export const holdsMachines = (i: Config["interfaces"][number]) =>
  ["ethernet", "vlan", "bridge", "bond", "wifi", "vxlan", "geneve", "l2tp"].includes(i.type) && (i.mode === "dhcp" || hasNetwork(i)) && !(i.type === "wifi" && i.wifi?.role === "client" && !i.wifi.fourAddress);

/** Zones where inside senders get another address, which is where the internet is. */
export const outsideZones = (c: Config) => new Set([...(c.standards ?? []), ...c.policies].filter((x) => !x.disabled && x.to && (x.sender?.use === "outgoing" || x.sender?.use === "address")).map((x) => x.to));

/** People that a policy or a service can name. */
export const people = making((c) => [...c.users, ...c.groups].map((x) => ({ value: x.name })), "users", "groups");
export const users = making((c) => c.users.map((x) => ({ value: x.name })), "users");
export const devices = making((c) => (c.devices ?? []).map((x) => ({ value: x.name })), "devices");
export const monitors = making((c) => (c.monitors ?? []).map((x) => ({ value: x.name })), "monitors");
export const certificates = making((c) => (c.certificates ?? []).map((x) => ({ value: x.name, note: x.domains.slice(0, 2).join(", ") || undefined })), "certificates");
/** RADIUS servers elsewhere. */
export const radiusServers = making((c) => (c.radiusServers ?? []).map((x) => ({ value: x.name, label: `${x.address}  ${x.name}` })), "radiusServers");
/** Objects that programs, policies and monitors fill. */
export const dynamicObjects = making((c) => c.addresses.filter((a) => a.type === "dynamic").map((x) => ({ value: x.name })), { kind: "addresses", with: { type: "dynamic" } });

export const ipv6Modes = {
  auto: "Automatic, as the network offers",
  slaac: "Automatic, router announcements (SLAAC)",
  dhcpv6: "Automatic, DHCPv6",
  static: "Fixed",
  prefix: "Part of the provider's prefix",
  "link-local": "Link-local only",
  off: "Off",
};

/** How an interface gets its IPv6 address. Without a setting it follows from the others, as in the firewall. */
export const ipv6Mode = (i: Record<string, unknown>): string => {
  if (i.ipv6Mode) return String(i.ipv6Mode);
  if (i.mode === "dhcp" || i.requestPrefix) return "auto";
  if (i.prefixFrom) return "prefix";
  if (((i.addresses as string[] | undefined) ?? []).some((a) => a.includes(":"))) return "static";
  return i.mode === "none" && i.type !== "pppoe" && i.type !== "mobile" ? "off" : "link-local";
};

/** Whether a router or server on the network gives an interface its IPv6 address. */
export const learnsIpv6 = (i: Record<string, unknown>) => ["auto", "slaac", "dhcpv6"].includes(ipv6Mode(i));
