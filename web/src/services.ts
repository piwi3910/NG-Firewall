import { useQuery } from "@tanstack/react-query";
import type { components } from "./schema";
import { client, type Config, take } from "./api";
import { type Item } from "./form";
import { making, type Option } from "./making";

type Catalog = components["schemas"]["ServiceCatalog"];
export type Known = Catalog["services"][number];

let catalog: Catalog = { services: [], categories: [] };

/** The services that every firewall knows. main.tsx loads them, so the menus of all pages have them. */
export const useServices = () =>
  useQuery({
    queryKey: ["services"],
    queryFn: async () => (catalog = await take(client.GET("/services"))),
    staleTime: Infinity,
  });

/** What a service lets through, such as "tcp/udp 53" or "tcp 22000, udp 21027". */
export function traffic(s: Known, all: Known[] = catalog.services): string {
  const parts = all.filter((x) => x.partOf === s.name);
  if (parts.length) {
    const ports = parts.map((p) => p.ports?.join(", ") ?? "");
    if (ports.every((p) => p && p === ports[0])) return `${parts.map((p) => p.protocol).join("/")} ${ports[0]}`;
    return parts.map((p) => traffic(p, all)).join(", ");
  }
  if (s.members) return s.members.join(", ");
  return [s.protocol, s.ports?.join(", ")].filter(Boolean).join(" ");
}

/** The use and the ports of a service by name. */
export function aboutService(c: Config, name: string): { title?: string; traffic: string; own: boolean } | undefined {
  const mine = c.services.find((s) => s.name === name);
  if (mine) return { title: mine.description, traffic: [mine.protocol === "group" ? "" : mine.protocol, (mine.members ?? mine.ports)?.join(", ")].filter(Boolean).join(" "), own: true };
  const known = catalog.services.find((s) => s.name === name);
  return known && { title: known.title, traffic: traffic(known), own: false };
}

const own = "Yours";
const option = (s: Known): Option => ({
  value: s.name,
  label: `${s.name} · ${s.title}${s.protocol === "icmp" ? "" : ` · ${traffic(s)}`}`,
  group: catalog.categories.find((c) => c.name === s.category)?.title,
});

const options = (c: Config, except: unknown, fits: (s: { name: string; protocol: string; ports?: string[] }) => boolean): Option[] => [
  ...c.services.filter((s) => s.name !== except && fits(s)).map((s) => ({ value: s.name, label: [s.name, s.description, [s.protocol === "group" ? "" : s.protocol, (s.members ?? s.ports)?.join(", ")].filter(Boolean).join(" ")].filter(Boolean).join(" · "), group: own })),
  ...catalog.services.filter((s) => s.name !== except && !c.services.some((x) => x.name === s.name) && fits(s)).map(option),
];

/** Services for a menu: first those of the configuration, then the known ones. */
export const serviceOptions = making((c, item: Item) => options(c, item.name, () => true), "services");

/** Services with ports for the protocol of a port forward. */
export const portOptions = making(
  (c, item: Item) => options(c, undefined, (s) => (s.protocol === item.protocol && Boolean(s.ports?.length)) || catalog.services.some((p) => p.partOf === s.name && p.protocol === item.protocol)),
  "services",
);

const same = (a: string[] | undefined, b: string[] | undefined) => [...(a ?? [])].sort().join() === [...(b ?? [])].sort().join();

/** Services of the configuration that say the same as the known one with their name. */
export const doubles = (c: Config, known: Known[]) =>
  c.services.filter((s) => known.some((k) => k.name === s.name && k.protocol === s.protocol && same(k.ports, s.ports) && same(k.members, s.members)));

/** Services with TCP ports, for the ports where a scanner looks for connections. */
export const tcpOptions = making(
  (c) => options(c, undefined, (s) => (s.protocol === "tcp" && Boolean(s.ports?.length)) || (s.protocol === "group" && c.services.some((x) => x.name === s.name)) || catalog.services.some((p) => p.partOf === s.name && p.protocol === "tcp")),
  { kind: "services", with: { protocol: "tcp" } },
);
