import { createContext, type ReactNode } from "react";
import type { Config } from "./api";
import type { Item } from "./form";

/** What a menu can add when the entry it should name does not exist yet. */
export const nouns = {
  addresses: "address object",
  services: "service",
  zones: "zone",
  interfaces: "interface",
  subnets: "IPAM subnet",
  allocations: "IPAM address",
  vrfs: "VRF",
  users: "user",
  groups: "group",
  devices: "device",
  tags: "tag",
  apps: "app",
  monitors: "monitor",
  actions: "action",
  alerts: "channel",
  certificates: "certificate",
  authorities: "authority",
  radiusServers: "RADIUS server",
  timeKeys: "key",
  dnsAccounts: "DNS account",
  serverPools: "load balancer",
  reverseProxies: "reverse proxy",
  kubernetesClusters: "Kubernetes cluster",
  timeRanges: "time range",
  webFilters: "web filter",
  fileTypes: "file type",
  domainLists: "domain list",
  tenantRestrictions: "tenant restriction",
  ruleSets: "rule set",
  bandwidths: "bandwidth",
  "webFirewall.profiles": "profile",
  "sdwan.lines": "WAN link",
  "sdwan.qualities": "SLA profile",
  "aiGateway.providers": "provider",
  "aiGateway.models": "model",
  "aiGateway.profiles": "profile",
  "aiGateway.promptClasses": "prompt class",
  "aiGateway.toolServers": "tool server",
  "dnsFilter.lists": "list",
  "dnsFilter.groups": "device group",
  "workloadBackup.destinations": "destination",
  storageProfiles: "storage profile",
  "quarantine.rules": "quarantine rule",
  hostDevices: "host device",
};
export type Kind = keyof typeof nouns;

/** with holds what the new entry must have to fit, such as the type of an object. */
export type Make = { kind: Kind; with?: Item };
/**
 * group is a heading in the menu. find is what a search looks at, if not the value and the label.
 * port names the interface that the entry is or uses, in zone. The menu then shows both, and whether it is connected.
 */
export type Option = { value: string; label?: string; group?: string; find?: string; port?: string; zone?: string; /** A few soft words at the end of the line. */ note?: string };
/** around is the entry that holds a list of entries, in a field of one of those. */
export type Options = ((config: Config, item: Item, around: Item) => Option[]) & { makes?: Make[] };

/** Lets a menu with these options also add what is not there yet. */
export const making = <F extends (config: Config, item: Item, around: Item) => Option[]>(options: F, ...makes: (Kind | Make)[]) => Object.assign(options, { makes: makes.map((m) => (typeof m === "string" ? { kind: m } : m)) as Make[] });

/** The page that adds an entry of a kind, or nothing when this user may not. main.tsx fills it. */
export const Makers = createContext<(kind: Kind) => ReactNode>(() => null);

/**
 * Set while a page is only there for its dialog. The list of that kind then shows
 * the dialog for a new entry and nothing else. With at it is the dialog of the entry
 * with that name, or of something in it: at is the rest of the path of a setting.
 */
export const Making = createContext<{ kind: string; with?: Item; at?: string[]; onDone: (name?: string) => void } | null>(null);

/** Where a setting can be changed. Without kind the page has no dialog for it, and shows as a whole. from is where the setting itself starts in its path, after the names of entries. */
export type Place = { page: ReactNode; label: string; kind?: string; at?: string[]; from?: number };
/** Finds the place of a setting by its path, or nothing when this user may not change it. main.tsx fills it. */
export const Places = createContext<(path: string[]) => Place | undefined>(() => undefined);
