import {
  Activity, Ban, Bell, Boxes, BrainCircuit, Bug, Building2, Cable, CalendarRange, CircleCheck, Clock4, Cloud, Container, CornerDownRight, DatabaseBackup, FileBadge, FileKey, Filter, Fingerprint, Funnel, Gauge, Globe, HeartPulse, KeyRound, Layers2, Link2,
  HardDrive, ListChecks, ListOrdered, LockOpen, type LucideIcon, Map as MapIcon, Network, OctagonX, PanelsTopLeft, Radar, RotateCcw, Route, Satellite, Server, Share2, Shield, ShieldAlert, ShieldBan, ShieldCheck, Smartphone, Split, SquareTerminal, Store, Tag, Tags, TriangleAlert, UserCheck, Users, Waypoints, Wifi, Workflow, Wrench, Zap,
} from "lucide-react";
import type { Config } from "./api";
import type { components } from "./schema";

type Schemas = components["schemas"];

/** What the firewall says about itself, as far as a diagram needs it. It is missing until the answer is there. */
export type Live = Partial<{
  aiGateway: Schemas["AiGatewayStatus"];
  bastion: Schemas["BastionStatus"];
  blocked: Schemas["BlockedStatus"];
  central: Schemas["CentralStatus"];
  certificates: Schemas["CertificateStatus"][];
  cluster: Schemas["ClusterStatus"];
  controllers: Schemas["ControllerStatus"][];
  dnsFilter: Schemas["DnsFilterStatus"];
  guests: Schemas["GuestStatus"];
  honeypot: Schemas["HoneypotStatus"];
  incidents: Schemas["IncidentStatus"];
  interfaces: Schemas["InterfaceStatus"][];
  monitors: Schemas["MonitorStatus"][];
  neighbors: Schemas["RoutingNeighbor"][];
  portal: Schemas["PortalStatus"];
  published: Schemas["PublishedStatus"][];
  quarantine: Schemas["QuarantineStatus"];
  radius: Schemas["RadiusStatus"];
  routes: Schemas["RouteTable"];
  sdwan: Schemas["SdwanStatus"];
  time: Schemas["TimeStatus"];
  vpn: Schemas["VpnStatus"][];
  storage: Schemas["StorageStatus"][];
  workloads: Schemas["WorkloadBackupStatus"];
}>;

export type Tone = "good" | "warn" | "bad";
/** Something in a box. to is its page. Without a page it is only named. */
export type Part = { name: string; to?: string; /** How many there are, or how it is. */ value?: string | number; tone?: Tone; /** It is there but does nothing now. */ off?: boolean };
export type Stage = { icon: LucideIcon; name: string; to?: string; value?: string | number; tone?: Tone; off?: boolean; parts?: Part[] };
/** What happens between two boxes. both is for what goes both ways. */
export type Step = { step: string; both?: boolean };
export type Flow = (Stage | Step)[];
export type Diagram = {
  /** Said to screen readers, and the name under which the browser remembers that it is hidden. */
  title: string;
  pages: string[];
  needs?: (keyof Live)[];
  draw: (c: Config, live: Live) => Flow;
};

type Policy = Config["policies"][number];

const on = <T extends { disabled?: boolean }>(list: T[] | undefined) => (list ?? []).filter((x) => !x.disabled);
/** Every policy that counts, also those in rule sets. */
const policies = (c: Config): Policy[] => [...on(c.policies), ...(c.ruleSets ?? []).flatMap((s) => on(s.policies))];
const using = (c: Config, test: (p: Policy) => unknown) => policies(c).filter(test).length;
const then = (step = "", both = false): Step => ({ step, both });
/** So many of all that work. */
function working(up: number | undefined, all: number): { value: string | number; tone?: Tone } {
  if (up === undefined || all === 0) return { value: all };
  return { value: `${up}/${all} up`, tone: up === all ? "good" : up ? "warn" : "bad" };
}
/** Whether a service runs, once the firewall said so. */
const service = (enabled: boolean | undefined, runs: boolean | undefined): Pick<Stage, "value" | "tone" | "off"> =>
  !enabled ? { value: "Off", off: true } : runs === undefined ? { value: "On" } : runs ? { value: "Running", tone: "good" } : { value: "Not running", tone: "bad" };
const internet: Stage = { icon: Globe, name: "Internet" };

// ---- websites and servers of your own ----

const pools = (c: Config) => c.serverPools ?? [];
function servers(c: Config, live: Live): Stage {
  const all = live.published?.flatMap((p) => p.servers).filter((s) => s.state !== "disabled");
  // Those without a health check count as working.
  return { icon: Server, name: "Servers", ...(all?.length ? working(all.filter((s) => s.state !== "down").length, all.length) : { value: pools(c).reduce((n, p) => n + p.servers.length, 0) }) };
}
function isSite(p: Policy) {
  const s = p.sendTo;
  return Boolean(s?.reverseProxy || (s?.pool && (s.mode ? s.mode === "https" || s.mode === "http" : s.certificate)));
}

// ---- tunnels ----

/** Like sideOf in tunnels.ts, which decides on which page a tunnel is. */
export type SideOf = (i: Config["interfaces"][number]) => "servers" | "clients" | undefined;

const kinds = { wireguard: "WireGuard", ipsec: "IPsec", openvpn: "OpenVPN" } as const;
function tunnels(c: Config, live: Live, side: "servers" | "clients", sideOf: SideOf) {
  const all = on(c.interfaces).filter((i) => sideOf(i) === side);
  const names = new Set(all.map((i) => i.name));
  const zones = c.zones.filter((z) => z.interfaces.some((i) => names.has(i))).map((z) => z.name);
  const peers = live.vpn?.filter((v) => names.has(v.interface)).flatMap((v) => v.peers);
  return {
    zones,
    peers: peers?.length ? { value: `${peers.filter((p) => p.connected).length}/${peers.length} connected`, tone: peers.some((p) => p.connected) ? ("good" as const) : undefined } : {},
    tunnels: { icon: Waypoints, name: "Tunnel interfaces", parts: Object.entries(kinds).map(([type, name]) => count(name, all.filter((i) => i.type === type).length)) } satisfies Stage,
  };
}

/** A part that is pale while there are none. */
const count = (name: string, n: number, to?: string): Part => ({ name, to, value: n || undefined, off: n === 0 });
const few = (names: string[], any: string) => (names.length === 0 ? any : names.length > 2 ? `${names.length} zones` : names.join(", "));

const reasons = { attack: ["IPS", "/ips"], malware: ["Malware", "/antivirus"], threat: ["Threat feeds", "/threats"], decoy: ["Honeypot", "/decoy"], dns: ["DNS", "/dns-filtering"], behaviour: ["Behaviour", "/behaviour"], flood: ["DoS", "/policies"] } as const;

/**
 * How the features work together, each for the pages it is about. A diagram says with technical terms what comes
 * after what and how much of it there is. It never explains, as that is behind the question marks.
 */
export const diagrams = (sideOf: SideOf): Diagram[] => [
  {
    title: "From interface to policy",
    pages: ["/interfaces", "/zones"],
    needs: ["interfaces"],
    draw(c, live) {
      const all = on(c.interfaces);
      const isUp = new Map(live.interfaces?.map((i) => [i.name, i.up]));
      const of = (...types: string[]) => all.filter((i) => types.includes(i.type));
      const ports = of("ethernet", "wifi", "mobile");
      const built = of("vlan", "bridge", "bond", "pppoe");
      return [
        { icon: Cable, name: "Physical interfaces", to: "/interfaces", value: live.interfaces ? `${ports.filter((i) => isUp.get(i.name)).length}/${ports.length} up` : ports.length }, // a port without a cable is nothing to worry about
        then("Carry"),
        { icon: Layers2, name: "Logical interfaces", to: "/interfaces", parts: [count("VLAN", of("vlan").length), count("Bridge, bond", of("bridge", "bond").length), count("PPPoE", of("pppoe").length), count("Tunnel", all.length - ports.length - built.length)] },
        then("Member of"),
        { icon: Boxes, name: "Zones", to: "/zones", value: c.zones.length },
        then("From, to"),
        { icon: Shield, name: "Policies", to: "/policies", value: on(c.policies).length },
      ];
    },
  },
  {
    title: "What policies match and apply",
    pages: ["/addresses", "/address-plan", "/services", "/apps", "/time-ranges", "/web-filters", "/company-accounts", "/file-types", "/domain-lists"],
    draw: (c) => [
      {
        icon: Tags, name: "Match",
        parts: [
          { name: "Zones", to: "/zones", value: c.zones.length },
          count("Address objects", c.addresses.length, "/addresses"),
          count("IPAM", (c.subnets?.length ?? 0) + (c.allocations?.length ?? 0), "/address-plan"),
          count("Services", c.services.length, "/services"),
          count("Applications", using(c, (p) => p.apps?.length), "/apps"),
          count("Time ranges", c.timeRanges?.length ?? 0, "/time-ranges"),
        ],
      },
      then("First match"),
      { icon: Shield, name: "Policies", to: "/policies", value: on(c.policies).length },
      then("Apply"),
      {
        icon: ShieldCheck, name: "Security and QoS",
        parts: [
          count("Web filters", using(c, (p) => p.webFilter), "/web-filters"),
          count("File blocking", using(c, (p) => p.blockFileTypes?.length), "/file-types"),
          count("Domain lists", c.domainLists?.length ?? 0, "/domain-lists"),
          count("Tenants", using(c, (p) => p.tenantRestriction), "/company-accounts"),
          count("Intrusion prevention", using(c, (p) => p.ips && p.ips !== "off"), "/ips"),
          count("SSL inspection", using(c, (p) => p.tls), "/decryption"),
          count("Traffic shaping", using(c, (p) => p.bandwidth), "/shaping"),
        ],
      },
    ],
  },
  {
    title: "How traffic is shaped",
    pages: ["/shaping"],
    draw(c) {
      const all = c.bandwidths ?? [];
      const shaped = on(c.shaping);
      return [
        { icon: Shield, name: "Policies", to: "/policies", parts: [count("Traffic shaping", using(c, (p) => p.bandwidth), "/policies"), count("Zone defaults", on(c.standards).filter((s) => s.bandwidth).length, "/policies")] },
        then("Apply"),
        { icon: Gauge, name: "Shaping profiles", to: "/shaping", parts: [count("Bandwidth limit", all.filter((b) => b.downloadMbit || b.uploadMbit).length), count("Queue priority", all.filter((b) => b.priority).length)] },
        then("Queue"),
        { icon: ListOrdered, name: "Bufferbloat control (SQM)", to: "/shaping", value: shaped.length || "Off", off: shaped.length === 0 },
        then("Send, receive", true),
        { icon: Cable, name: "WAN interfaces", to: "/interfaces", parts: shaped.slice(0, 3).map((s) => ({ name: s.interface, value: `${s.downloadMbit}/${s.uploadMbit} Mbit/s` })) },
      ];
    },
  },
  {
    title: "How a rule set is evaluated",
    pages: ["/rule-sets"],
    draw: (c) => [
      { icon: Shield, name: "Policies", to: "/policies", parts: [count("Jump to rule set", on(c.policies).filter((p) => p.action === "apply").length)] },
      then("Jump"),
      { icon: ListChecks, name: "Rule sets", to: "/rule-sets", value: c.ruleSets?.length ?? 0, parts: [{ name: "Policies", value: (c.ruleSets ?? []).reduce((n, s) => n + on(s.policies).length, 0) }] },
      then("No match"),
      { icon: CornerDownRight, name: "Next policy" },
      then("No match"),
      { icon: ShieldBan, name: "Implicit deny" },
    ],
  },
  {
    title: "How tags are set and used",
    pages: ["/tags"],
    draw: (c) => [
      { icon: ListChecks, name: "Set tag", parts: [count("Tagging rules", on(c.tagging).length, "/tags"), count("Policies", using(c, (p) => p.setTag), "/policies"), count("Static routes", on(c.routes).filter((r) => r.tag).length, "/routes")] },
      then("Mark"),
      { icon: Tag, name: "Traffic tags", to: "/tags", value: c.tags?.length ?? 0 },
      then("Match"),
      { icon: Filter, name: "Match tag", parts: [count("Policies", using(c, (p) => p.tags?.length), "/policies"), count("DSCP marking", (c.tags ?? []).filter((t) => t.dscp).length), { name: "Route redistribution", to: "/routing" }] },
    ],
  },
  {
    title: "Path of a connection to a load balancer",
    pages: ["/server-pools"],
    needs: ["published"],
    draw: (c, live) => [
      { icon: Smartphone, name: "Clients" },
      then("TCP, TLS, HTTP"),
      { icon: Shield, name: "Policies", to: "/policies", parts: [count("Load balancer", using(c, (p) => p.sendTo?.pool)), count("Reverse proxy", using(c, (p) => p.sendTo?.reverseProxy), "/reverse-proxy")] },
      then("Forward"),
      { icon: Split, name: "Load balancer", to: "/server-pools", value: pools(c).length },
      then("Health check"),
      servers(c, live),
    ],
  },
  {
    title: "Path of a request to a website",
    pages: ["/reverse-proxy", "/web-firewall"],
    needs: ["published"],
    draw: (c, live) => [
      { icon: Smartphone, name: "Clients" },
      then("HTTP, HTTPS"),
      { icon: Shield, name: "Policies", to: "/policies", value: using(c, isSite) },
      then("TLS"),
      { icon: Globe, name: "Reverse proxy", to: "/reverse-proxy", parts: [{ name: "Host and path" }, { name: "Certificates", to: "/certificates" }] },
      then("Decrypted"),
      { icon: ShieldAlert, name: "WAF", to: "/web-firewall", parts: [count("Detect", using(c, (p) => p.webFirewall?.mode === "detect")), count("Prevent", using(c, (p) => p.webFirewall?.mode === "block"))] },
      then("HTTP"),
      { icon: Split, name: "Load balancer", to: "/server-pools", value: pools(c).length },
      then("Health check"),
      servers(c, live),
    ],
  },
  {
    title: "Life of a certificate",
    pages: ["/certificates"],
    needs: ["certificates"],
    draw(c, live) {
      const all = c.certificates ?? [];
      const by = (...ways: string[]) => all.filter((x) => ways.includes(x.challenge)).length;
      const used = new Set(live.certificates?.flatMap((x) => x.usedIn ?? []));
      // Those that the firewall made for its services are in the list as well.
      const mine = live.certificates?.filter((x) => all.some((y) => y.name === x.name));
      return [
        { icon: FileKey, name: "Issuer", parts: [count("ACME", by("http", "tls-alpn", "dns")), count("Own CA", by("own-authority")), count("External CA", by("upload", "request")), count("Self-signed", by("self-signed"))] },
        then("Issue, renew"),
        { icon: FileBadge, name: "Certificates", to: "/certificates", ...(mine?.length ? { value: `${mine.filter((x) => x.state === "valid").length}/${mine.length} valid`, tone: mine.every((x) => x.state === "valid") ? "good" : mine.some((x) => x.state === "failed" || x.state === "expired") ? "bad" : "warn" } : { value: all.length }) },
        then("Present"),
        { icon: Link2, name: "Services", value: used.size ? `${used.size} in use` : undefined, parts: [{ name: "Reverse proxy", to: "/reverse-proxy" }, { name: "SSL VPN", to: "/ssl-vpn" }, { name: "IPsec", to: "/vpn" }, { name: "802.1X", to: "/radius" }] },
      ];
    },
  },
  {
    title: "How traffic is inspected",
    pages: ["/ips", "/antivirus", "/decryption"],
    draw(c) {
      const tls = (way: string) => (c.decryption?.enabled ? using(c, (p) => p.tls === way) : 0);
      return [
        { icon: Shield, name: "Policies", to: "/policies", value: on(c.policies).filter((p) => p.action === "allow").length, parts: [{ name: "Allow" }] },
        then("TLS"),
        { icon: LockOpen, name: "SSL inspection", to: "/decryption", parts: [count("Certificate", tls("check")), count("Full", tls("open")), count("Inbound", tls("own-servers"))] },
        then("Cleartext"),
        { icon: Bug, name: "Inspection", parts: [count("Intrusion prevention", c.ips?.enabled ? using(c, (p) => p.ips && p.ips !== "off") : 0, "/ips"), count("Malware scanning", c.antivirus?.enabled ? using(c, (p) => p.antivirus) : 0, "/antivirus")] },
        then("Verdict"),
        { icon: TriangleAlert, name: "Response", parts: [{ name: "Log", to: "/log" }, { name: "Notifications", to: "/notifications" }, { name: "Quarantine", to: "/quarantine", off: !c.quarantine?.enabled }] },
      ];
    },
  },
  {
    title: "Path of a DNS query",
    // The page DNS servers has a path of its own, with the names of the servers.
    pages: ["/dns-filtering", "/dns-groups", "/dns-zones"],
    needs: ["dnsFilter"],
    draw(c, live) {
      const f = c.dnsFilter;
      const enabled = Boolean(f?.enabled);
      const recursive = enabled && f?.options?.some((o) => o.name === "resolution.mode" && o.value === "recursive");
      const encrypted = on(c.dns.encryptedForwarders).length;
      const own = enabled ? on(f?.upstreams).filter((u) => u.address !== "127.0.0.1:53").length : 0;
      return [
        { icon: Smartphone, name: "Clients", value: few(c.zones.filter((z) => z.access?.includes("dns")).map((z) => z.name), "No zone") },
        then(f?.intercept ? "Intercepted" : "Port 53"),
        {
          icon: Funnel, name: "DNS filter", to: "/dns-filtering", ...service(enabled, live.dnsFilter?.enabled ? live.dnsFilter.filtering : undefined),
          parts: [count("Categories", f?.categories?.length ?? 0), count("Device groups", f?.groups?.length ?? 0, "/dns-groups"), count("DNS zones", (f?.hosted ?? []).filter((h) => h.name.startsWith("zone/")).length, "/dns-zones")],
        },
        then("Not blocked"),
        { icon: Server, name: "DNS server", to: "/dns", parts: [count("Local records", c.dns.hosts?.length ?? 0), { name: "DHCP names", to: "/dhcp" }] },
        then(recursive ? "Recursive" : encrypted && !own ? "DoT" : "Forward"),
        { icon: Cloud, name: recursive ? "Authoritative servers" : "Upstream servers", to: "/dns", value: recursive ? undefined : own || encrypted || c.dns.forwarders.length },
      ];
    },
  },
  {
    title: "Path of a connection through the proxy",
    pages: ["/proxy"],
    draw(c) {
      const p = c.proxy;
      const ports = { http: ["HTTP", p?.httpPort ?? 3128], socks: ["SOCKS", p?.socksPort ?? 1080], ftp: ["FTP", p?.ftpPort ?? 2121] } as const;
      return [
        { icon: Smartphone, name: "Clients", value: few(p?.from ?? [], "No zone") },
        then("Explicit"),
        { icon: Share2, name: "Proxy", to: "/proxy", ...service(p?.enabled, undefined), parts: (Object.keys(ports) as (keyof typeof ports)[]).map((k) => ({ name: ports[k][0], value: ports[k][1], off: Boolean(p?.protocols?.length && !p.protocols.includes(k)) })) },
        then("As the client"),
        { icon: Shield, name: "Policies", to: "/policies", parts: [{ name: "Web filters", to: "/web-filters" }, { name: "SSL inspection", to: "/decryption" }] },
        then("Allow"),
        internet,
      ];
    },
  },
  {
    title: "Path of an AI request",
    pages: ["/ai", "/ai-providers", "/ai-models", "/ai-profiles", "/ai-rules", "/ai-classes", "/ai-tools"],
    needs: ["aiGateway"],
    draw(c, live) {
      const a = c.aiGateway;
      return [
        { icon: BrainCircuit, name: "AI gateway", to: "/ai", ...service(a?.enabled, live.aiGateway?.enabled ? live.aiGateway.working : undefined) },
        then("Identify"),
        { icon: UserCheck, name: "Access profiles", to: "/ai-profiles", value: a?.profiles?.length ?? 0 },
        then("First match"),
        { icon: Split, name: "Routing rules", to: "/ai-rules", value: on(a?.rules).length, parts: [count("Prompt classes", a?.promptClasses?.length ?? 0, "/ai-classes")] },
        then("Target"),
        { icon: Boxes, name: "Models", to: "/ai-models", value: on(a?.models).length },
        then("API key"),
        { icon: Cloud, name: "Upstream", parts: [count("Providers", a?.providers?.length ?? 0, "/ai-providers"), count("MCP servers", on(a?.toolServers).length, "/ai-tools")] },
      ];
    },
  },
  {
    title: "From signatures and feeds to the live feed",
    pages: ["/threat-center", "/threat-sources"],
    draw(c) {
      const sources = on(c.ips?.sources).length || 1; // none means the standard one
      const t = c.threatBlocking;
      return [
        { icon: Cloud, name: "Signatures and feeds", to: "/threat-sources", parts: [{ name: "Signature sources", to: "/ips", value: sources, off: !c.ips?.enabled }, count("Blocklists", t?.lists?.length ?? 0, "/threats")] },
        then("Download"),
        {
          icon: ShieldCheck, name: "Protections",
          parts: [
            { name: "Threat blocking", to: "/threats", off: !t?.enabled },
            { name: "Intrusion prevention", to: "/ips", off: !c.ips?.enabled },
            { name: "DNS filtering", to: "/dns-filtering", off: !c.dnsFilter?.enabled },
            { name: "Honeypot", to: "/decoy", off: !c.decoy?.enabled },
          ],
        },
        then("Verdict"),
        { icon: Radar, name: "Live feed", to: "/threat-center" },
      ];
    },
  },
  {
    title: "Where threat blocking acts",
    pages: ["/threats"],
    draw: (c) => [
      { icon: Globe, name: "Ingress", value: few(c.threatBlocking?.zones ?? [], "No zone") },
      then("Packets"),
      { icon: ShieldBan, name: "Threat blocking", to: "/threats", ...service(c.threatBlocking?.enabled, undefined), parts: [count("Feeds", c.threatBlocking?.lists?.length ?? 0, "/addresses"), { name: "XDP early drop", to: "/interfaces", off: on(c.interfaces).filter((i) => i.type === "ethernet").every((i) => i.xdp === "off") }] },
      then("Not listed"),
      { icon: Shield, name: "Policies", to: "/policies", value: on(c.policies).length },
    ],
  },
  {
    title: "From detection to quarantine",
    pages: ["/quarantine", "/behaviour"],
    needs: ["quarantine"],
    draw(c, live) {
      const q = c.quarantine;
      const rules = on(q?.rules);
      const asked = rules.flatMap((r): string[] => r.triggers);
      const cuts = q?.enabled && !q.monitor;
      const counts = (k: keyof typeof reasons) => Boolean(q?.enabled) && (k === "behaviour" ? ["country", "volume", "scan"].some((r) => asked.includes(r)) : asked.includes(k));
      const now = live.quarantine?.devices.length;
      return [
        { icon: Radar, name: "Triggers", parts: (Object.keys(reasons) as (keyof typeof reasons)[]).map((k) => ({ name: reasons[k][0], to: reasons[k][1], off: !counts(k) })) },
        then("Detected"),
        { icon: OctagonX, name: "Quarantine rules", to: "/quarantine", ...(q?.enabled && now ? { value: `${now} in quarantine`, tone: "warn" } : service(q?.enabled, undefined)), parts: [count("Rules", rules.length), count("Overrides", on(q?.overrides).length)] },
        then(q?.monitor ? "Monitor only" : "Action"),
        { icon: Ban, name: "Enforcement", parts: [{ name: "Alert", to: "/notifications", off: !q?.enabled }, { name: "Firewall", off: !cuts }, { name: "Switches and access points", to: "/switches", off: !(cuts && (q.atSwitch || rules.some((r) => r.action === "disconnect"))) }] },
      ];
    },
  },
  {
    title: "From honeypot to policy",
    pages: ["/decoy"],
    needs: ["honeypot"],
    draw(c, live) {
      const d = c.decoy;
      const objects = c.addresses.filter((a) => a.type === "honeypot").map((a) => a.name);
      const used = using(c, (p) => [...(p.sources ?? []), ...(p.destinations ?? [])].some((n) => objects.includes(n)));
      return [
        { icon: Radar, name: "Senders", value: live.honeypot ? live.honeypot.senders.length : undefined, tone: live.honeypot?.senders.length ? "warn" : undefined },
        then("TCP connection"),
        { icon: Server, name: "Honeypot", to: "/decoy", ...service(d?.enabled, live.honeypot?.answers), parts: [count("Decoys", d?.addresses?.length ?? 0), { name: "Services", value: d?.services?.length || 11 }] },
        then("Hit"),
        { icon: OctagonX, name: "Response", parts: [{ name: "Alert", to: "/notifications", off: !d?.enabled }, { name: "Quarantine", to: "/quarantine", off: !(c.quarantine?.enabled && c.quarantine.reasons?.includes("decoy")) }, count("Address objects", objects.length, "/addresses")] },
        then("Source match"),
        { icon: Shield, name: "Policies", to: "/policies", value: used, off: used === 0 },
      ];
    },
  },
  {
    title: "From detection to blocklist",
    pages: ["/blocked"],
    needs: ["blocked"],
    draw(c, live) {
      const b = c.blockAttackers;
      const asked: string[] = b?.reasons?.length ? b.reasons : ["sign-in"];
      const n = live.blocked?.senders.length;
      return [
        { icon: Radar, name: "Triggers", parts: [{ name: "Failed sign-ins", off: !(b?.enabled && asked.includes("sign-in")) }, { name: "Intrusion prevention", to: "/ips", off: !(b?.enabled && asked.includes("attack")) }, count("DoS protection", using(c, (p) => p.guard?.then === "block"), "/policies")] },
        then("Source IP"),
        { icon: ShieldBan, name: "Automatic blocklist", to: "/blocked", ...(n ? { value: `${n} blocked`, tone: "warn" } : service(b?.enabled, undefined)), parts: [{ name: "Duration", value: `${b?.minutes || 60} min` }] },
        then("Drop"),
        { icon: Globe, name: "Ingress", value: few(b?.zones ?? [], "No zone") },
      ];
    },
  },
  {
    title: "From route source to next hop",
    pages: ["/routes", "/routing", "/vrfs"],
    needs: ["neighbors", "routes"],
    draw(c, live) {
      const all = [c.routing, ...(c.vrfs ?? []).map((v) => v.routing)];
      const protocol = (name: string, set: (r: NonNullable<Config["routing"]>) => unknown, ...is: string[]): Part[] => {
        if (!all.some((r) => r && set(r))) return name === "BGP" || name === "OSPF" ? [{ name, to: "/routing", off: true }] : [];
        const near = live.neighbors?.filter((n) => is.includes(n.protocol));
        return [{ name, to: "/routing", ...(near ? (near.length ? working(near.filter((n) => n.up).length, near.length) : { value: "No neighbor", tone: "warn" as const }) : {}) }];
      };
      return [
        {
          icon: Waypoints, name: "Route sources",
          parts: [
            { name: "Connected" },
            count("Static", on(c.routes).length + (c.vrfs ?? []).reduce((n, v) => n + on(v.routes).length, 0), "/routes"),
            ...protocol("BGP", (r) => r.bgp?.as, "bgp"), ...protocol("OSPF", (r) => r.ospf?.interfaces?.length, "ospf", "ospfv3"), ...protocol("IS-IS", (r) => r.isis?.interfaces?.length, "isis"), ...protocol("RIP", (r) => r.rip?.interfaces?.length, "rip", "ripng"),
          ],
        },
        then("Lowest distance"),
        { icon: MapIcon, name: "Routing table", value: live.routes && `${live.routes.total} routes`, parts: [count("VRFs", c.vrfs?.length ?? 0, "/vrfs")] },
        then("Longest prefix"),
        { icon: Route, name: "Next hop", parts: [{ name: "Interfaces", to: "/interfaces" }] },
      ];
    },
  },
  {
    title: "How SD-WAN selects a link",
    pages: ["/sdwan"],
    needs: ["sdwan"],
    draw(c, live) {
      const s = c.sdwan;
      const lines = on(s?.lines);
      const isUp = (x: { measure: Schemas["SdwanMeasure"] }) => x.measure.state !== "down";
      return [
        { icon: Shield, name: "Policies", to: "/policies", parts: [count("Policy routing", using(c, (p) => p.wayOut?.lines?.length || p.wayOut?.site))] },
        then("No match"),
        { icon: Split, name: "Steering rules", value: on(s?.steering).length, parts: [count("Traffic tags", new Set(on(s?.steering).flatMap((r) => r.tags ?? [])).size, "/tags"), count("Traffic shapers", new Set(on(s?.steering).flatMap((r) => r.bandwidths ?? [])).size, "/shaping")] },
        then("Match"),
        { icon: Gauge, name: "SLA profiles", value: s?.qualities?.length ?? 0, parts: [{ name: "Latency" }, { name: "Jitter" }, { name: "Loss" }] },
        then("Select"),
        {
          icon: Workflow, name: "WAN links", to: "/sdwan", ...working(live.sdwan?.lines.filter(isUp).length, live.sdwan?.lines.length ?? lines.length),
          parts: (live.sdwan?.lines ?? []).slice(0, 4).map((l) => ({ name: l.name, value: l.measure.state === "down" ? "down" : l.measure.latencyMs === undefined ? undefined : `${Math.round(l.measure.latencyMs)} ms`, tone: l.measure.state === "down" ? "bad" : undefined })),
        },
        then("WireGuard"),
        { icon: Building2, name: "Sites", value: on(s?.sites).length, parts: live.sdwan?.tunnels.length ? [{ name: "Tunnels", ...working(live.sdwan.tunnels.filter(isUp).length, live.sdwan.tunnels.length) }] : undefined },
      ];
    },
  },
  {
    title: "Path of an inbound VPN connection",
    pages: ["/vpn"],
    needs: ["vpn"],
    draw(c, live) {
      const t = tunnels(c, live, "servers", sideOf);
      return [
        { icon: Smartphone, name: "Remote peers", ...t.peers },
        then("Dial in"),
        { ...t.tunnels, to: "/vpn" },
        then("Member of"),
        { icon: Boxes, name: "Zone", to: "/zones", value: few(t.zones, "None") },
        then("From"),
        { icon: Shield, name: "Policies", to: "/policies", value: on(c.policies).filter((p) => t.zones.includes(p.from)).length },
        then("Allow"),
        { icon: Network, name: "Internal networks" },
      ];
    },
  },
  {
    title: "Path of an outbound VPN connection",
    pages: ["/vpn-clients"],
    needs: ["vpn"],
    draw(c, live) {
      const t = tunnels(c, live, "clients", sideOf);
      return [
        { icon: Network, name: "Internal networks" },
        then("Route"),
        { icon: Shield, name: "Policies", to: "/policies", value: on(c.policies).filter((p) => t.zones.includes(p.to)).length },
        then("To"),
        { icon: Boxes, name: "Zone", to: "/zones", value: few(t.zones, "None") },
        then("Member of"),
        { ...t.tunnels, to: "/vpn-clients" },
        then("Dial out"),
        { icon: Cloud, name: "Remote servers", ...t.peers },
      ];
    },
  },
  {
    title: "Path of an SSL VPN session",
    pages: ["/ssl-vpn"],
    needs: ["portal"],
    draw(c, live) {
      const apps = on(c.portalApps);
      return [
        { icon: Users, name: "Users", to: "/users", value: live.portal?.enabled && c.portal?.enabled ? `${live.portal.users.length} signed in` : undefined },
        then("HTTPS"),
        { icon: Fingerprint, name: "Authentication", to: "/sign-in", parts: [{ name: "Two-factor", off: c.portal?.withoutTwoFactor }] },
        then("Session"),
        { icon: PanelsTopLeft, name: "Portal", to: "/ssl-vpn", ...service(c.portal?.enabled, live.portal?.enabled ? live.portal.running : undefined) },
        then("Proxied"),
        { icon: Server, name: "Internal apps", parts: [count("Websites", apps.filter((a) => (a.kind ?? "website") === "website").length), count("Screens", apps.filter((a) => a.kind === "vnc" || a.kind === "rdp").length), count("SSH", on(c.sshServers).filter((s) => s.portal).length)] },
      ];
    },
  },
  {
    title: "Path of an SSH session",
    pages: ["/bastion"],
    needs: ["bastion"],
    draw: (c, live) => [
      { icon: Users, name: "Users", to: "/users", value: live.bastion?.enabled ? `${live.bastion.sessions.length} sessions` : undefined },
      then(c.bastion?.port ? `SSH ${c.bastion.port}` : "SSH"),
      { icon: SquareTerminal, name: "SSH bastion", to: "/bastion", ...service(c.bastion?.enabled, live.bastion?.enabled ? live.bastion.running : undefined), parts: [count("Recorded servers", on(c.sshServers).filter((s) => s.record).length)] },
      then("SSH"),
      { icon: Server, name: "SSH servers", value: on(c.sshServers).length },
    ],
  },
  {
    title: "Path of an 802.1X authentication",
    pages: ["/radius"],
    needs: ["radius"],
    draw: (c, live) => c.radius?.use === "remote" && !c.radius.enabled ? [
      { icon: Smartphone, name: "Supplicants" },
      then("EAP"),
      { icon: Wifi, name: "Authenticators", to: "/interfaces", value: on(c.interfaces).filter((i) => i.wifi?.role === "access-point" && i.wifi.security === "accounts" && i.wifi.radius !== "built-in").length, parts: [{ name: "Wi-Fi networks" }] },
      then("RADIUS"),
      { icon: KeyRound, name: "Remote RADIUS servers", to: "/radius", parts: on(c.radiusServers).filter((s) => c.radius?.servers?.includes(s.name)).map((s) => ({ name: s.name })) },
    ] : [
      { icon: Smartphone, name: "Supplicants", value: live.radius?.enabled && c.radius?.enabled ? `${live.radius.connected.length} connected` : undefined },
      then("EAP"),
      { icon: Wifi, name: "Authenticators", value: on(c.radiusClients).length, parts: [{ name: "Access points, switches" }] },
      then("RADIUS 1812"),
      { icon: KeyRound, name: "RADIUS server", to: "/radius", ...service(c.radius?.enabled, live.radius?.enabled ? live.radius.running : undefined) },
      then("Accept, VLAN"),
      { icon: Users, name: "Accounts", to: "/radius", value: c.networkAccounts?.length ?? 0 },
    ],
  },
  {
    title: "Path of a guest",
    pages: ["/guests"],
    needs: ["guests"],
    draw(c, live) {
      const g = c.guestAccess;
      const ways = { terms: "Terms", voucher: "Vouchers", user: "Users" } as const;
      return [
        { icon: Smartphone, name: "Guest devices", value: few(g?.zones ?? [], "No zone") },
        then("Redirect"),
        { icon: Wifi, name: "Captive portal", to: "/guests", ...service(g?.enabled, undefined), parts: (g?.methods?.length ? g.methods : []).map((m) => ({ name: ways[m] })) },
        then("Signed in"),
        { icon: Shield, name: "Policies", to: "/policies", value: on(c.policies).filter((p) => g?.zones?.includes(p.from)).length, parts: live.guests?.enabled ? [{ name: "Devices", value: live.guests.devices.length }] : undefined },
        then("Allow"),
        internet,
      ];
    },
  },
  {
    title: "From signal to root cause",
    pages: ["/incidents"],
    needs: ["incidents"],
    draw(c, live) {
      const s = live.incidents;
      const open = (s?.incidents ?? []).filter((i) => i.state === "open" && i.decision !== "ignore");
      const off = !c.incidents?.enabled;
      return [
        { icon: Activity, name: "Signals", off, parts: [{ name: "Events", to: "/log", off }, { name: "Baselines", value: s && !off ? `${s.learned}/${s.measurements}` : undefined, off }, { name: "Log patterns", value: off ? undefined : s?.patterns, off }] },
        then("Correlate"),
        { icon: TriangleAlert, name: "Incidents", to: "/incidents", ...(off ? { value: "Off", off } : s ? { value: `${open.length} open`, tone: open.length ? "warn" : "good" } : {}) },
        then("Decide"),
        { icon: Bell, name: "Notifications", to: "/notifications", value: on(c.alerts).length, off },
        then("Analyze"),
        { icon: BrainCircuit, name: "Assistant", to: "/assistant", value: !c.assistant?.enabled ? "Off" : c.incidents?.analysis === "automatic" ? "Automatic" : "On request", off: off || !c.assistant?.enabled },
      ];
    },
  },
  {
    title: "From trigger to action",
    pages: ["/monitors", "/actions", "/schedules"],
    needs: ["monitors"],
    draw(c, live) {
      const does = (...types: string[]) => (c.actions ?? []).filter((a) => types.includes(a.type)).length;
      const tested = live.monitors?.filter((m) => m.tested);
      return [
        { icon: HeartPulse, name: "Triggers", parts: [{ ...count("Monitors", on(c.monitors).length, "/monitors"), ...(tested?.length && working(tested.filter((m) => m.up).length, tested.length)) }, count("Schedules", on(c.schedules).length, "/schedules"), count("Watchdog", on(c.watchdog?.rules).filter((r) => r.run?.length || r.afterwards?.length).length, "/watchdog")] },
        then("Run"),
        { icon: Zap, name: "Actions", to: "/actions", value: c.actions?.length ?? 0 },
        then("Execute"),
        { icon: CircleCheck, name: "Effect", parts: [count("Notification", does("alert"), "/notifications"), count("Webhook", does("webhook")), count("Reconnect", does("reconnect")), count("Address object", does("add-address", "remove-address"), "/addresses"), count("Enable, disable", does("turn-on", "turn-off"))] },
      ];
    },
  },
  {
    title: "How the watchdog recovers a service",
    pages: ["/watchdog"],
    draw(c) {
      const rules = on(c.watchdog?.rules);
      const does = (a: string) => rules.filter((r) => r.action === a).length;
      return [
        { icon: HeartPulse, name: "Health check", to: "/watchdog", value: rules.length, parts: [count("Network", rules.filter((r) => ["ping", "tcp", "http", "dns"].includes(r.check)).length), count("Monitor", rules.filter((r) => r.check === "monitor").length, "/monitors"), count("Container, module", rules.filter((r) => r.check === "container" || r.check === "module").length)] },
        then("Failures"),
        { icon: Wrench, name: "Recovery", parts: [count("Restart interface", does("restart-interface")), count("Restart container", does("restart-container")), count("Restart module", does("restart-module")), count("Actions", does("run-actions"), "/actions")] },
        then("Attempts used"),
        { icon: RotateCcw, name: "Restart firewall", value: rules.filter((r) => r.atLast === "restart-firewall" || r.action === "restart-firewall").length, off: !rules.some((r) => r.atLast === "restart-firewall" || r.action === "restart-firewall") },
      ];
    },
  },
  {
    title: "From event to message",
    pages: ["/notifications"],
    draw: (c) => [
      { icon: Activity, name: "Sources", parts: [{ name: "Events" }, { name: "Log search", to: "/log" }] },
      then("Match"),
      { icon: ListChecks, name: "Rules", to: "/notifications", value: on(c.notificationRules).length },
      then("Send"),
      { icon: Bell, name: "Channels", to: "/notifications", value: on(c.alerts).length },
    ],
  },
  {
    title: "How the time is distributed",
    pages: ["/time"],
    needs: ["time"],
    draw(c, live) {
      const from = on(c.timeSources);
      const of = (...types: string[]) => from.filter((s) => types.includes(s.type)).length;
      const t = live.time;
      return [
        { icon: Satellite, name: "Time sources", parts: [count("NTP", c.ntp.servers.length + of("server", "pool")), count("GNSS", of("gps")), count("PPS", of("pulse")), count("PTP", of("clock", "ptp"))] },
        then("Synchronize"),
        { icon: Clock4, name: "System clock", to: "/time", ...(t && (t.synchronized ? { value: t.stratum ? `Stratum ${t.stratum}` : "Synchronized", tone: "good" } : { value: "Not synchronized", tone: "warn" })) },
        then("Serve"),
        { icon: Network, name: "Clients", parts: [{ name: "NTP", value: few(c.zones.filter((z) => z.access?.includes("ntp")).map((z) => z.name), "") || undefined, off: !c.zones.some((z) => z.access?.includes("ntp")) }, count("PTP", on(c.ptpServers).length)] },
      ];
    },
  },
  {
    title: "How network equipment is integrated",
    pages: ["/switches"],
    needs: ["controllers"],
    draw(c, live) {
      const all = on(c.controllers as { disabled?: boolean }[] | undefined).length;
      const gear = live.controllers?.flatMap((x) => x.equipment);
      const of = (k: string) => gear?.filter((e) => e.kind === k).length ?? 0;
      return [
        { icon: Shield, name: "This firewall", parts: [count("VLANs", on(c.interfaces).filter((i) => i.type === "vlan").length, "/interfaces"), { name: "Quarantine", to: "/quarantine", off: !(c.quarantine?.enabled && c.quarantine.atSwitch) }] },
        then("API", true),
        { icon: Link2, name: "Controllers", to: "/switches", ...working(live.controllers?.filter((x) => x.state === "connected").length, live.controllers?.length ?? all) },
        then("Manage", true),
        { icon: Network, name: "Equipment", parts: [count("Switches", of("switch")), count("Access points", of("access-point")), count("SSIDs", live.controllers?.reduce((n, x) => n + x.wifi.length, 0) ?? 0)] },
      ];
    },
  },
  {
    title: "How configuration reaches the firewalls",
    pages: ["/central"],
    needs: ["central"],
    draw(c, live) {
      const s = live.central;
      if (s?.role === "client")
        return [
          { icon: Building2, name: "Central server", value: s.server?.connected ? "Connected" : "Not connected", tone: s.server?.connected ? "good" : "bad" },
          then("Signed"),
          { icon: Layers2, name: "Shared configurations", to: "/central", value: s.server?.shared.length ?? 0 },
          then("Commit"),
          { icon: Shield, name: "This firewall", parts: [count("Managed settings", s.managed.length), count("Overridden", s.overridden?.length ?? 0)] },
        ];
      const all = s?.firewalls ?? [];
      return [
        { icon: Building2, name: "Central server", ...(c.central?.role === "server" ? { value: "This firewall" } : { value: "Off", off: true }) },
        then("Publish"),
        { icon: Layers2, name: "Shared configurations", to: "/central", value: on(c.central?.shared).length },
        then(`Signed, TCP ${c.central?.port || 8444}`),
        { icon: Shield, name: "Managed firewalls", ...(s ? { ...working(all.filter((f) => f.connected).length, all.length) } : { value: c.central?.firewalls?.length ?? 0 }), parts: all.length ? [{ name: "In sync", value: `${all.filter((f) => f.inSync).length}/${all.length}` }] : undefined },
      ];
    },
  },
  {
    title: "How the cluster members work together",
    pages: ["/cluster"],
    needs: ["cluster"],
    draw(c, live) {
      const [a, b] = live.cluster?.members ?? [];
      const member = (m: typeof a, name: string): Stage =>
        m ? { icon: Shield, name: m.name, ...(!m.online ? { value: "Offline", tone: "bad" } : m.active.length ? { value: "Active", tone: "good" } : { value: "Backup", tone: "good" }), parts: [{ name: "In sync", off: !m.inSync }, ...(m.failedPorts.length ? [{ name: "Ports down", value: m.failedPorts.length, tone: "bad" as const }] : [])] } : { icon: Shield, name, off: true, value: "Not set up" };
      return [
        member(a, "First member"),
        then(`Sync${c.cluster?.link ? ` on ${c.cluster.link}` : ""}`, true),
        { icon: Network, name: "Shared addresses", to: "/cluster", parts: [{ name: "Interfaces", to: "/interfaces", value: on(c.interfaces).length }, { name: "Connections" }] },
        then("Failover", true),
        member(b, "Second member"),
      ];
    },
  },
  {
    title: "How disks get to a storage system",
    pages: ["/storage"],
    needs: ["storage"],
    draw(c, live) {
      const s = live.storage?.filter((x) => x.state !== "off");
      const disks = live.storage?.flatMap((x) => x.disks);
      const used = disks?.filter((d) => d.inUse);
      return [
        { icon: Container, name: "Workloads", parts: [count("Virtual machines", on(c.virtualMachines).length, "/virtual-machines"), count("Containers", on(c.containers).length, "/containers")] },
        then("Mount"),
        { icon: HardDrive, name: "Disks", ...working(used?.filter((d) => d.ready).length, used?.length ?? 0) },
        then("NFS, SMB, iSCSI, NVMe/TCP", true),
        { icon: Server, name: "Storage profiles", to: "/storage", ...working(s?.filter((x) => x.state === "running").length, s?.length ?? on(c.storageProfiles).length) },
      ];
    },
  },
  {
    title: "How workloads are backed up",
    pages: ["/workload-backup"],
    needs: ["workloads"],
    draw(c, live) {
      const d = live.workloads?.destinations.filter((x) => x.state !== "off");
      return [
        { icon: Container, name: "Workloads", parts: [count("Virtual machines", on(c.virtualMachines).length, "/virtual-machines"), count("Containers", on(c.containers).length, "/containers")] },
        then("Snapshot"),
        { icon: CalendarRange, name: "Schedules", to: "/workload-backup", value: on(c.workloadBackup?.schedules).length },
        then("Encrypted"),
        { icon: DatabaseBackup, name: "Destinations", ...working(d?.filter((x) => x.state === "available").length, d?.length ?? on(c.workloadBackup?.destinations).length) },
        then("Retain"),
        { icon: Store, name: "Stored backups", value: live.workloads?.backups.length },
      ];
    },
  },
];
