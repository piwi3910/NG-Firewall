import type { ReactNode } from "react";
import { Link, useLocation, useSearchParams } from "react-router";
import { type Config, type Event, useDraft } from "./api";
import type { components } from "./schema";
import { live } from "./scope";

/** What the log has to show for a page of settings. With reporting on, the list of all connections says more. */
type Ask = { kind?: string; part?: Part; search?: string };
type Page = { label: string; ask: (c: Config) => Ask | undefined; /** What has to be so before something shows up. */ hint: string };

export type Part = components["schemas"]["LogPart"];

const groups = { network: "Network", access: "Access and websites", protection: "Protection", apps: "Apps and modules", firewall: "The firewall itself" };
/**
 * Every service and feature that writes to the log, in the order of the menu. to is the page with its
 * settings, which gets the switch to these entries by itself. What only writes a few events that must
 * last is read from the log on the drive, and the rest from the one of the services.
 */
export const parts: Record<Part, { label: string; group: keyof typeof groups; to?: string; lasting?: true }> = {
  interfaces: { label: "Interfaces", group: "network", to: "/interfaces" },
  internet: { label: "Internet connections", group: "network", to: "/internet-lines" },
  sdwan: { label: "SD-WAN", group: "network", to: "/sdwan" },
  dhcp: { label: "DHCP", group: "network", to: "/dhcp" },
  dns: { label: "DNS servers", group: "network", to: "/dns" },
  "dns-filter": { label: "DNS filter", group: "network" },
  "dynamic-dns": { label: "Dynamic DNS", group: "network", to: "/dynamic-dns" },
  routing: { label: "Routing protocols", group: "network", to: "/routing" },
  ipv6: { label: "IPv6 translation", group: "network" },
  multicast: { label: "mDNS and IGMP", group: "network", to: "/discovery" },
  wifi: { label: "Wi-Fi", group: "network" },
  switches: { label: "Network integrations", group: "network", to: "/switches" },
  devices: { label: "New devices", group: "network", to: "/devices" },
  vpn: { label: "VPN", group: "access", to: "/vpn" },
  portal: { label: "SSL VPN", group: "access", to: "/ssl-vpn" },
  bastion: { label: "SSH bastion", group: "access", to: "/bastion" },
  "reverse-proxy": { label: "Reverse proxy", group: "access", to: "/reverse-proxy" },
  certificates: { label: "Certificates", group: "access", to: "/certificates" },
  "wifi-accounts": { label: "802.1X accounts (RADIUS)", group: "access", to: "/radius" },
  guests: { label: "Captive portal", group: "access", to: "/guests" },
  proxy: { label: "Proxy", group: "protection", to: "/proxy" },
  quarantine: { label: "Quarantine", group: "protection", to: "/quarantine", lasting: true },
  blocks: { label: "Automatic blocklist", group: "protection", to: "/blocked", lasting: true },
  decoy: { label: "Honeypot", group: "protection", to: "/decoy", lasting: true },
  behaviour: { label: "Behaviour analytics", group: "protection", to: "/behaviour", lasting: true },
  ips: { label: "Intrusion prevention engine", group: "protection" },
  malware: { label: "Malware scanner", group: "protection" },
  threats: { label: "Threat feed hits", group: "protection" },
  "web-firewall": { label: "Web firewall engine", group: "protection" },
  decryption: { label: "SSL inspection engine", group: "protection" },
  apps: { label: "App recognition", group: "protection" },
  "ai-gateway": { label: "AI gateway", group: "apps", to: "/ai" },
  containers: { label: "Containers and virtual machines", group: "apps", to: "/containers" },
  "workload-backup": { label: "VM and pod backup", group: "apps", to: "/workload-backup" },
  modules: { label: "Modules", group: "apps", to: "/modules" },
  changes: { label: "Authentication and audit", group: "firewall" },
  configuration: { label: "Configuration", group: "firewall", to: "/history" },
  monitors: { label: "Monitors", group: "firewall", to: "/monitors" },
  incidents: { label: "Incidents", group: "firewall", to: "/incidents" },
  watchdog: { label: "Watchdog", group: "firewall", to: "/watchdog" },
  schedules: { label: "Schedules", group: "firewall", to: "/schedules" },
  updates: { label: "Updates", group: "firewall", to: "/updates" },
  backups: { label: "Backups", group: "firewall", to: "/backups" },
  hardware: { label: "Hardware and drives", group: "firewall", to: "/hardware" },
  ups: { label: "UPS", group: "firewall", to: "/ups" },
  time: { label: "Time", group: "firewall", to: "/time" },
  cluster: { label: "Cluster", group: "firewall", to: "/cluster" },
  central: { label: "Central management", group: "firewall", to: "/central" },
  telemetry: { label: "SNMP", group: "firewall", to: "/telemetry" },
  assistant: { label: "Assistant", group: "firewall", to: "/assistant" },
  firewall: { label: "Everything else", group: "firewall" },
};
export const groupOf = (p: Part) => groups[parts[p].group];
export const isPart = (p: string | null): p is Part => p !== null && Object.hasOwn(parts, p);
/** What the log asks for to show a part. */
export const askFor = (part: Part): Ask => (parts[part].lasting ? { part } : { part, kind: "service" });

const logs = "Connections show here when the log of their policy is on, or all of them while reporting is on.";
const connections = (c: Config, search: string): Ask => ({ search, ...(c.reporting?.enabled && { kind: "connection" }) });

/** The pages of settings that write to the log. A page that is added here gets the switch to its entries by itself. */
const pages: Record<string, Page> = {
  "/ips": { label: "Intrusion prevention", ask: () => ({ kind: "ips" }), hint: "Attacks show here, from policies whose traffic is inspected." },
  "/antivirus": { label: "Malware scanning", ask: () => ({ kind: "malware" }), hint: "Files with malware show here, from policies whose downloads are scanned." },
  "/apps": { label: "Application control", ask: (c) => connections(c, "-app:none"), hint: logs },
  "/decryption": { label: "SSL inspection", ask: (c) => connections(c, "-decryption:none"), hint: logs },
  "/web-firewall": { label: "WAF profiles", ask: () => ({ kind: "web" }), hint: "Suspicious requests to your websites show here." },
  "/company-accounts": {
    label: "Tenant restrictions",
    // The service refuses private accounts, so the log only has the connections to it.
    ask: (c) => {
      const used = c.policies.filter((p) => p.tenantRestriction).map((p) => p.name);
      return used.length ? connections(c, `policy:${used.join(",")}`) : undefined;
    },
    hint: logs,
  },
  "/threats": { label: "Threat blocking", ask: () => ({ kind: "threat" }), hint: "Traffic from and to addresses on a list shows here." },
  "/quarantine": { label: "Quarantine", ask: () => askFor("quarantine"), hint: "Each device that goes into quarantine or leaves it shows here." },
  "/blocked": { label: "Automatic blocklist", ask: () => askFor("blocks"), hint: "Repeated failed sign-ins show here, and each sender that is blocked." },
  "/decoy": { label: "Honeypot", ask: () => askFor("decoy"), hint: "Each new service that a sender connects to and each new user name or request shows here." },
  "/behaviour": { label: "Behaviour analytics", ask: () => askFor("behaviour"), hint: "What a device does for the first time shows here, once it is known." },
  "/web-filters": { label: "Web filters", ask: () => ({ search: "-webfilter:none" }), hint: "Each blocked website shows here, also when the policy does not log." },
  "/file-types": { label: "File types", ask: () => ({ search: "-filetype:none" }), hint: "Each file that a policy blocks shows here, also when the policy does not log." },
  "/proxy": { label: "Proxy", ask: () => askFor("proxy"), hint: "What the settings of the proxy refuse shows here." },
};
for (const [part, { label, to }] of Object.entries(parts) as [Part, (typeof parts)[Part]][])
  if (to) pages[to] ??= { label, ask: () => askFor(part), hint: `What ${label} does shows here, from the moment that it is in use.` };

/** Other pages that share a part of the log with the page that the part names. */
const sharing: Record<string, Part> = { "/vpn-clients": "vpn" };
for (const [page, part] of Object.entries(sharing)) pages[page] = pages[parts[part].to!]!;

/** DNS has a log of its own. */
const dns: Record<string, string> = { "/dns-filtering": "DNS filtering", "/dns-groups": "Device groups" };
const activity = "/dns-activity";

const ofKind: Record<string, string> = { ips: "/ips", malware: "/antivirus", web: "/web-firewall", threat: "/threats" };

/** The pages with the settings behind an entry of the log. */
export function settingsOf(e: Event) {
  const all = [ofKind[e.kind], e.part && parts[e.part].to, e.decryption && "/decryption"];
  return all.flatMap((to) => (to ? [{ to, label: pages[to]!.label }] : []));
}

/** The settings that the log is open for: those somebody came from, unless another kind was chosen since. */
function settingsFor(params: URLSearchParams) {
  const from = params.get("of") ?? "";
  const part = params.get("part");
  if (isPart(part)) return sharing[from] === part ? from : parts[part].to;
  return ofKind[params.get("kind") ?? ""] ?? (pages[from] ? from : undefined);
}
export const hintFor = (params: URLSearchParams) => pages[settingsFor(params) ?? ""]?.hint;

/** How the log was left, by page of settings, so that going back and forth keeps the filters. Only until the page loads again. */
const left = new Map<string, { asked: string; now: string }>();
let dnsFrom = "/dns-filtering";

/** Remembers the filters of the log for the way back to it. */
export function keepLog(params: URLSearchParams) {
  const k = left.get(params.get("of") ?? "");
  if (!k) return;
  const now = new URLSearchParams(params);
  now.delete("event");
  // Only as long as it still shows what belongs to these settings.
  const asked = new URLSearchParams(k.asked.split("?")[1]);
  const same = now.get("kind") === asked.get("kind") && now.get("part") === asked.get("part") && (now.get("search") ?? "").includes(asked.get("search") ?? "");
  k.now = same ? `/log?${now}` : k.asked;
}

function useLogOf(page: string) {
  const config = useDraft().data?.config;
  const ask = config && pages[page]?.ask(config);
  if (!ask) return undefined;
  const asked = `/log?${new URLSearchParams({ of: page, ...ask })}`;
  const before = left.get(page);
  const to = before?.asked === asked ? before.now : asked;
  return { to, onClick: () => void left.set(page, { asked, now: to }) };
}

/** A link to the entries of this page of settings, in a sentence. */
export function LogLink({ children }: { children: ReactNode }) {
  const log = useLogOf(useLocation().pathname);
  return live && log ? <Link {...log}>{children}</Link> : children;
}

type Other = { to: string; label: string; onClick?: () => void };

function Two({ name, settings, log }: { name: string; settings?: Other; log?: Other }) {
  const item = (here: string, other?: Other) =>
    other ? (
      <Link to={other.to} onClick={other.onClick} className="az-seg__item no-underline!">{other.label}</Link>
    ) : (
      <span aria-current="page" className="az-seg__item az-seg__item--active">{here}</span>
    );
  return (
    <nav aria-label={`Settings and log: ${name}`} className="az-seg">
      {item("Settings", settings)}
      {item("Log", log)}
    </nav>
  );
}

function ToLog({ page }: { page: string }) {
  const log = useLogOf(page);
  return log ? <Two name={pages[page]!.label} log={{ ...log, label: "Log" }} /> : null;
}

/** Goes back and forth between settings and what they write to the log. It is part of the head of every page that has both. */
export function SettingsAndLog() {
  const { pathname } = useLocation();
  const [params] = useSearchParams();
  if (!live) return null;
  if (pathname === "/log") {
    const to = settingsFor(params);
    return to ? <Two name={pages[to]!.label} settings={{ to, label: `${pages[to]!.label} settings` }} /> : null;
  }
  if (pathname === activity) return <Two name={dns[dnsFrom]!} settings={{ to: dnsFrom, label: `${dns[dnsFrom]} settings` }} />;
  if (dns[pathname]) return <Two name={dns[pathname]} log={{ to: activity, label: "Log", onClick: () => void (dnsFrom = pathname) }} />;
  return pages[pathname] ? <ToLog page={pathname} /> : null;
}
