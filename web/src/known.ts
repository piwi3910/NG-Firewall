import { useQuery } from "@tanstack/react-query";
import { client, type Config, take } from "./api";
import { making, type Option } from "./making";

type Address = Config["addresses"][number];
export type FileType = NonNullable<Config["fileTypes"]>[number];

let known: Address[] = [];

/** The address objects that every firewall has. main.tsx loads them, so the menus of all pages have them. */
export const useKnownAddresses = () =>
  useQuery({
    queryKey: ["known-addresses"],
    queryFn: async () => (known = await take(client.GET("/known-addresses"))),
    staleTime: Infinity,
  });

/** Those whose name the configuration does not use for something of its own, which takes the place. */
export const knownAddresses = (c: Config): Address[] => {
  const own = new Set([...c.addresses, ...(c.subnets ?? []), ...(c.allocations ?? [])].map((x) => x.name));
  return known.filter((a) => !own.has(a.name));
};

/** An address object by name, also one that every firewall has. */
export const addressNamed = (c: Config, name: string): Address | undefined => c.addresses.find((a) => a.name === name) ?? knownAddresses(c).find((a) => a.name === name);

/** Whether an object is made of single addresses, and not of networks. */
export const singles = (c: Config, a: Address | undefined): boolean => Boolean(a && (a.type === "group" ? a.members?.every((m) => singles(c, addressNamed(c, m))) : a.values?.every((v) => !/[/-]/.test(v))));

export const readyMade = "Ready-made";

/** Ready-made objects for a menu. */
export const knownOptions = (c: Config): Option[] => knownAddresses(c).map((a) => ({ value: a.name, label: `${a.name} · ${a.description}`, group: readyMade, find: `${a.name} ${a.description} ${[...(a.values ?? []), ...(a.members ?? [])].join(" ")}` }));

let files: FileType[] = [];

/** The file types that every firewall has, loaded like the address objects. */
export const useKnownFileTypes = () =>
  useQuery({
    queryKey: ["known-file-types"],
    queryFn: async () => (files = await take(client.GET("/known-file-types"))),
    staleTime: Infinity,
  });

export const knownFileTypes = (c: Config): FileType[] => files.filter((t) => !c.fileTypes?.some((x) => x.name === t.name));

/** File types for a menu: own ones first, then the ready-made ones. */
export const fileTypes = making(
  (c, item) => [
    ...(c.fileTypes ?? []).filter((t) => t.name !== item.name).map((t) => ({ value: t.name })),
    ...knownFileTypes(c).map((t) => ({ value: t.name, label: `${t.name} · ${t.description}`, group: readyMade, find: `${t.name} ${t.description} ${[...(t.extensions ?? []), ...(t.members ?? [])].join(" ")}` })),
  ],
  "fileTypes",
);

/** Domain lists for a field that takes them next to typed domains. */
export const domainLists = making((c, item) => (c.domainLists ?? []).filter((l) => l.name !== item.name).map((l) => ({ value: l.name, label: [l.name, l.description].filter(Boolean).join(" · "), group: "Domain lists", find: `${l.name} ${l.description ?? ""} ${[...(l.domains ?? []), ...(l.members ?? [])].join(" ")}` })), "domainLists");
