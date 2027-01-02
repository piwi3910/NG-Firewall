import { ArrowUpRight, Plus, X } from "lucide-react";
import { type ReactNode, useContext, useLayoutEffect, useRef, useState } from "react";
import { useNavigate } from "react-router";
import { type Config, type Problem, samePath } from "./api";
import { Uses } from "./collection";
import { type Field, flatten, Input, type Item, unflatten, same, useNaming } from "./form";
import { type About, Help } from "./help";
import { Making, making } from "./making";
import { certificates, dynamicObjects, fixedObjects, people } from "./objects";
import { descriptionField, disabledField, nameField, names, priorities, tagOptions } from "./pages/collections";
import { appChoices, useApps } from "./pages/apps";
import { sdwanHubs, sdwanLines, sdwanQualities } from "./pages/sdwan";
import { serviceOptions } from "./services";
import { Button, Check, Choice, Dialog, IconButton, Notice } from "./ui";

export type Link = { label: string; to: string };
/** The address of a page with the dialog of one entry open. */
export const openAt = (page: string, list: string, name: unknown) => `${page}?${new URLSearchParams({ open: `${list}:${String(name)}` })}`;

const filled = (v: unknown): boolean => (Array.isArray(v) ? v.length > 0 : v !== undefined && v !== "" && v !== false);
const has = (i: Item, key: string) => Object.entries(i).some(([k, v]) => (k === key || k.startsWith(`${key}.`)) && filled(v));
const list = (v: unknown) => (v as string[] | undefined) ?? [];

export const prefer = {
  order: "the first line in the list",
  latency: "the shortest delay",
  jitter: "the steadiest delay",
  loss: "the least loss",
  share: "divide connections over all",
};
const steered = (i: Item) => !i["wayOut.normal"] && !i["wayOut.gateway"] && !i["wayOut.interface"] && (list(i["wayOut.lines"]).length > 0 || !!i["wayOut.site"]);

export const pools = making((c) => (c.serverPools ?? []).map((p) => ({ value: p.name })), "serverPools");
export const reverseProxies = making((c) => (c.reverseProxies ?? []).map((p) => ({ value: p.name })), "reverseProxies");
export const profiles = making((c) => (c.webFirewall?.profiles ?? []).map((p) => ({ value: p.name })), "webFirewall.profiles");
export const timeRanges = making((c) => (c.timeRanges ?? []).map((t) => ({ value: t.name })), "timeRanges");
export const webFilters = making((c) => (c.webFilters ?? []).map((f) => ({ value: f.name })), "webFilters");
export const ruleSets = making((c) => (c.ruleSets ?? []).map((t) => ({ value: t.name })), "ruleSets");

export const bandwidths = making((c) => (c.bandwidths ?? []).map((b) => ({ value: b.name })), "bandwidths");

export const senderFields: Field[] = [
  {
    key: "sender.use",
    label: "Source address becomes",
    type: "choice",
    none: "As between these zones",
    options: () => [
      { value: "outgoing", label: "The address of the outgoing interface (masquerade)" },
      { value: "address", label: "Another address" },
      { value: "keep", label: "Unchanged, no source NAT" },
    ],
  },
  { key: "sender.address", label: "Address", net: { take: "own" }, options: fixedObjects, placeholder: "203.0.113.20", show: (i) => i["sender.use"] === "address" },
  { key: "sender.ipv6", label: "Also for IPv6", type: "check", show: (i) => i["sender.use"] === "outgoing", help: "Only for a connection that gives no IPv6 prefix for your networks, such as a backup line" },
];
export const wayOutFields: Field[] = [
  { key: "wayOut.normal", label: "Follow the routing table, as an exception", type: "check", show: (i) => !steered(i) && !i["wayOut.gateway"] && !i["wayOut.interface"] },
  { key: "wayOut.lines", label: "SD-WAN lines", type: "list", only: true, options: sdwanLines, show: (i) => !i["wayOut.normal"] && !i["wayOut.gateway"] && !i["wayOut.interface"] },
  { key: "wayOut.interface", label: "Or through interface", type: "choice", none: "None", options: names("interfaces"), show: (i) => !i["wayOut.normal"] && !i["wayOut.gateway"] && !steered(i) },
  { key: "wayOut.gateway", label: "Or to gateway", net: {}, options: fixedObjects, placeholder: "198.51.100.1", show: (i) => !i["wayOut.normal"] && !i["wayOut.interface"] && !steered(i) },
  { key: "wayOut.site", label: "Through an SD-WAN hub", type: "choice", none: "No, directly", options: sdwanHubs, show: (i) => steered(i) },
  { key: "wayOut.prefer", label: "Prefer", type: "choice", none: prefer.order, options: () => Object.entries(prefer).filter(([value]) => value !== "order").map(([value, label]) => ({ value, label })), show: steered },
  { key: "wayOut.quality", label: "Needed quality", type: "choice", none: "Any line that works", options: sdwanQualities, show: steered },
  { key: "wayOut.strict", label: "Drop the traffic while this way is down", type: "check", show: (i) => !i["wayOut.normal"] && has(i, "wayOut"), help: "Otherwise it follows the routing table meanwhile" },
];
export const ipsField: Field = {
  key: "ips",
  label: "When it finds an attack",
  type: "choice",
  none: "As between these zones",
  options: () => [
    { value: "detect", label: "Only raise an alert" },
    { value: "block", label: "Stop the connection" },
    { value: "off", label: "Do not look for attacks" },
  ],
};
export const keywordField: Field = { key: "logKeyword", label: "Keyword in the log", placeholder: "None", help: "Find the entries with keyword:yours in the log" };

const refuses = (i: Item) => i.action === "deny" || i.action === "reject";
// A reverse proxy of its own can also be for HTTP. What does not fit that, the check of the firewall says.
const poolMode = (i: Item) => (i["sendTo.reverseProxy"] ? "https" : i["sendTo.mode"] ? String(i["sendTo.mode"]) : i["sendTo.certificate"] ? "https" : "tcp");
const pooled = (i: Item) => !!i["sendTo.pool"] || !!i["sendTo.reverseProxy"];
const asked = (i: Item, ...modes: string[]) => pooled(i) && modes.includes(poolMode(i));
const signsIn = (i: Item) => asked(i, "https") && !!i["signIn.enabled"];
const forwards = (i: Item) => (i.action === "allow" || i.action === "continue") && i.to !== "firewall" && !has(i, "apps") && !has(i, "webFilter") && !has(i, "wayOut");
const serves = (i: Item) => pooled(i) && i.action === "allow";

/** The parts that send traffic to servers. All are the setting sendTo, so a policy has one of them. */
type Way = "sendTo.address" | "sendTo.pool" | "reverseProxy";
const sending = (i: Item): Way | undefined => (i["sendTo.address"] ? "sendTo.address" : !pooled(i) && !i["sendTo.mode"] ? undefined : ["https", "http"].includes(poolMode(i)) ? "reverseProxy" : "sendTo.pool");
/** A policy for the dialog, which always says how the firewall answers for a pool. */
const opened = (p: Item): Item => {
  const i = flatten(p, every);
  return pooled(i) ? { ...i, "sendTo.mode": poolMode(i) } : i;
};
const poolKeys = ["sendTo.mode", "sendTo.certificate", "sendTo.hostNames", "sendTo.path", "sendTo.redirectHttp"];
const poolField: Field = { key: "sendTo.pool", label: "Load balancer", type: "choice", options: pools };
const certificateField: Field = { key: "sendTo.certificate", label: "Certificate", type: "choice", none: "Automatic (SNI)", options: certificates, with: (i) => ({ domains: list(i["sendTo.hostNames"]) }) };
const hostNamesField: Field = { key: "sendTo.hostNames", label: "Hostnames", type: "list", placeholder: "www.example.com" };
/** Without a reverse proxy of its own, the policy has the settings of the website. */
const alone = (i: Item) => !i["sendTo.reverseProxy"];
const poolLinks = (i: Item): Link[] => [
  ...(i["sendTo.reverseProxy"] ? [{ label: `Open ${String(i["sendTo.reverseProxy"])}`, to: openAt("/reverse-proxy", "reverseProxies", i["sendTo.reverseProxy"]) }] : []),
  ...(i["sendTo.pool"] ? [{ label: `Open ${String(i["sendTo.pool"])}`, to: openAt("/server-pools", "serverPools", i["sendTo.pool"]) }] : []),
  ...(i["sendTo.certificate"] ? [{ label: "Certificate", to: openAt("/certificates", "certificates", i["sendTo.certificate"]) }] : []),
];

/** Where a policy sends its traffic, with the settings of the reverse proxy that it names. */
export function sentTo(c: Config, p: Config["policies"][number]): NonNullable<typeof p.sendTo> | undefined {
  if (!p.sendTo?.reverseProxy) return p.sendTo;
  const r = c.reverseProxies?.find((x) => x.name === p.sendTo?.reverseProxy);
  return { reverseProxy: p.sendTo.reverseProxy, pool: r?.pool, mode: r?.mode || "https", certificate: r?.certificate, hostNames: r?.hostNames, path: r?.path, redirectHttp: r?.redirectHttp };
}

type Part = {
  key: string;
  title: string;
  /** Properties besides those below key. */
  also?: string[];
  /** One of the parts of Way, which share their settings. */
  way?: true;
  /** Fields of which it needs one, and what to say when all are empty. */
  needs?: [fields: string[], say: string];
  fields: Field[];
  /** Whether it can be added. What has a value shows anyway. */
  fits: (i: Item) => boolean;
  start?: Item;
  about?: About;
  links?: (i: Item) => Link[];
};

/** What a policy can do besides its decision. It shows only the parts that it has. */
const parts: Part[] = [
  {
    key: "sendTo.address",
    also: ["sendTo.port"],
    way: true,
    title: "Port forward",
    about: "Destination NAT (DNAT): passes the traffic on to one server inside, at the same or another port. To share it among several servers, or for websites, use a load balancer or the reverse proxy.",
    needs: [["sendTo.address"], "Enter the address of the server, or remove the port forward"],
    fits: (i) => forwards(i) && !pooled(i),
    fields: [
      { key: "sendTo.address", label: "Address of the server", net: {}, options: fixedObjects, placeholder: "192.168.1.10" },
      { key: "sendTo.port", label: "Port of the server", placeholder: "The same port" },
    ],
  },
  {
    key: "sendTo.pool",
    also: poolKeys,
    way: true,
    title: "Load balancer",
    about: "Shares connections among the servers of a load balancer and leaves out those that do not work. For websites, the reverse proxy does this too.",
    needs: [["sendTo.pool"], "Choose the load balancer, or remove that part"],
    fits: (i) => forwards(i) && i.action === "allow" && !i["sendTo.address"],
    start: { "sendTo.mode": "tcp" },
    fields: [
      poolField,
      {
        key: "sendTo.mode",
        label: "Type",
        type: "choice",
        options: () => [
          { value: "tcp", label: "TCP: everything as it is" },
          { value: "tls", label: "TLS: the firewall handles encryption" },
          { value: "tls-passthrough", label: "TLS passthrough: the servers handle encryption" },
        ],
      },
      { ...certificateField, none: "None", show: (i) => i["sendTo.mode"] === "tls" },
      { ...hostNamesField, show: (i) => i["sendTo.mode"] === "tls-passthrough" },
    ],
    links: poolLinks,
  },
  {
    key: "reverseProxy",
    also: ["sendTo.reverseProxy", "sendTo.pool", ...poolKeys],
    way: true,
    title: "Reverse proxy",
    about: "Answers for websites inside: chooses by host name and path, shows the certificate, and shares the work among the servers of a load balancer.",
    needs: [["sendTo.pool", "sendTo.reverseProxy"], "Choose a reverse proxy, or the load balancer with the servers of the website"],
    fits: (i) => forwards(i) && i.action === "allow" && !i["sendTo.address"],
    start: { "sendTo.mode": "https", "sendTo.redirectHttp": true },
    fields: [
      { key: "sendTo.reverseProxy", label: "Reverse proxy", type: "choice", none: "Only for this policy", options: reverseProxies },
      { ...poolField, label: "Backend (load balancer)", show: alone },
      {
        key: "sendTo.mode",
        label: "Frontend protocol",
        type: "choice",
        options: () => [
          { value: "https", label: "HTTPS" },
          { value: "http", label: "HTTP" },
        ],
        show: alone,
      },
      { ...certificateField, show: (i) => alone(i) && i["sendTo.mode"] === "https" },
      { ...hostNamesField, show: alone },
      { key: "sendTo.path", label: "Path prefix", placeholder: "Every path", show: alone },
      { key: "sendTo.redirectHttp", label: "Redirect HTTP to HTTPS", type: "check", show: (i) => alone(i) && i["sendTo.mode"] === "https" },
    ],
    links: poolLinks,
  },
  {
    key: "webFirewall",
    title: "Web firewall (WAF)",
    about: "Looks for attacks in the requests to a website, such as SQL injection. It works together with the reverse proxy.",
    // Without a place for the traffic, it brings the reverse proxy along.
    fits: (i) => i.action === "allow" && (sending(i) ? asked(i, "https", "http") : forwards(i)),
    start: { "webFirewall.mode": "detect" },
    fields: [
      {
        key: "webFirewall.mode",
        label: "When it finds an attack",
        type: "choice",
        options: () => [
          { value: "detect", label: "Only write it to the log" },
          { value: "block", label: "Stop the request" },
        ],
      },
      { key: "webFirewall.profile", label: "Profile", type: "choice", none: "Usual, without exceptions", options: profiles },
    ],
    links: (i) => [i["webFirewall.profile"] ? { label: `Open ${String(i["webFirewall.profile"])}`, to: openAt("/web-firewall", "webFirewall.profiles", i["webFirewall.profile"]) } : { label: "Open WAF profiles", to: "/web-firewall" }],
  },
  {
    key: "signIn",
    title: "Pre-authentication",
    about: "Visitors see a sign-in page of the firewall before they reach the servers. Users and groups, above, say who may enter.",
    fits: (i) => i.action === "allow" && asked(i, "https"),
    start: { "signIn.enabled": true },
    fields: [
      { key: "signIn.enabled", label: "Ask visitors to sign in", type: "check" },
      { key: "signIn.openPaths", label: "Open without signing in", type: "list", placeholder: "/api/webhook", help: "Paths for apps and services that cannot show a page, with everything below them" },
      { key: "signIn.portal", label: "Show it on the SSL VPN portal", type: "check", help: "To those who may enter. They then sign in on the portal" },
    ],
    links: () => [{ label: "Ways to sign in", to: "/sign-in" }],
  },
  {
    key: "ips",
    title: "Intrusion prevention",
    fits: (i) => i.action === "allow" && i.to !== "firewall" && !pooled(i),
    start: { ips: "detect" },
    fields: [ipsField],
    links: () => [{ label: "Open intrusion prevention", to: "/ips" }],
  },
  {
    key: "antivirus",
    title: "Malware scanning",
    about: "Scans downloads. Encrypted ones are only scanned where SSL inspection of this policy opens connections.",
    fits: (i) => i.action === "allow" && i.to !== "firewall" && !pooled(i),
    start: { antivirus: "block" },
    fields: [
      {
        key: "antivirus",
        label: "When it finds malware",
        type: "choice",
        options: () => [
          { value: "detect", label: "Only write it to the log" },
          { value: "block", label: "Stop the file" },
        ],
      },
    ],
    links: () => [{ label: "Open malware scanning", to: "/antivirus" }],
  },
  {
    key: "webFilter",
    title: "Web filter",
    about: "Decides which websites this policy allows, by kind or by name.",
    fits: (i) => i.action === "allow" && i.to !== "firewall" && !has(i, "sendTo") && !has(i, "wayOut") && !has(i, "sender"),
    fields: [{ key: "webFilter", label: "Filter", type: "choice", none: "None", options: webFilters }],
    links: (i) => [i.webFilter ? { label: `Open ${String(i.webFilter)}`, to: openAt("/web-filters", "webFilters", i.webFilter) } : { label: "Open web filters", to: "/web-filters" }],
  },
  {
    key: "tls",
    title: "SSL inspection",
    about: "Checks the certificates of servers, or opens encrypted connections (SSL, TLS) so that intrusion prevention and malware scanning can read them.",
    fits: (i) => i.action === "allow" && i.to !== "firewall" && !pooled(i),
    start: { tls: "check" },
    fields: [
      {
        key: "tls",
        label: "Encrypted connections",
        type: "choice",
        options: () => [
          { value: "check", label: "Only check the certificates of servers" },
          { value: "open", label: "Open them: devices need our certificate" },
          { value: "own-servers", label: "Open them to our own servers" },
        ],
        help: "To open them, also add intrusion prevention or malware scanning",
      },
    ],
    links: () => [{ label: "Open SSL inspection", to: "/decryption" }],
  },
  {
    key: "ai",
    title: "AI gateway",
    about: "Takes requests that programs make to AI services, such as Anthropic, OpenAI and Gemini, to the AI gateway. Its profiles decide about them. The firewall opens these connections, so devices need its certificate.",
    fits: (i) => i.action === "allow" && i.to !== "firewall" && !pooled(i),
    start: { ai: "gateway" },
    fields: [
      {
        key: "ai",
        label: "AI services",
        type: "choice",
        options: () => [
          { value: "gateway", label: "Take requests through the gateway" },
          { value: "gateway-only", label: "And refuse all other AI apps" },
        ],
      },
    ],
    links: () => [{ label: "Open AI gateway", to: "/ai" }],
  },
  {
    key: "companyAccounts",
    title: "Tenant restrictions",
    about: "People can sign in to services such as Google, Microsoft 365, ChatGPT and Slack only with accounts of your company. The firewall opens these connections, so devices need its certificate.",
    fits: (i) => i.action === "allow" && i.to !== "firewall" && !pooled(i),
    start: { companyAccounts: true },
    fields: [{ key: "companyAccounts", label: "Refuse other accounts", type: "check" }],
    links: () => [{ label: "Open tenant restrictions", to: "/company-accounts" }],
  },
  {
    key: "bandwidth",
    also: ["bandwidthFor"],
    title: "Traffic shaping",
    about: "Limits the bandwidth and gives priority (QoS). The first matching policy with a bandwidth counts, also when a policy further down makes the decision.",
    fits: (i) => (i.action === "allow" || i.action === "continue") && i.to !== "firewall" && !pooled(i) && i.tls !== "own-servers",
    fields: [
      { key: "bandwidth", label: "Bandwidth", type: "choice", none: "As between these zones", options: bandwidths },
      {
        key: "bandwidthFor", label: "Whose speed it is", type: "choice", none: "Of the side that opens the connection", show: (i) => has(i, "bandwidth"),
        options: () => [{ value: "receiver", label: "Of the side it goes to" }], help: "Download is towards this side. With a speed for each address, its addresses count",
      },
    ],
    links: (i) => (i.bandwidth ? [{ label: `Open ${String(i.bandwidth)}`, to: openAt("/shaping", "bandwidths", i.bandwidth) }] : []),
  },
  {
    key: "wayOut",
    title: "Policy routing",
    about: "Chooses the gateway, interface or SD-WAN lines for this traffic, instead of the routing table (policy-based routing, PBR).",
    fits: (i) => (i.action === "allow" || i.action === "continue") && i.to !== "firewall" && !has(i, "apps") && !has(i, "webFilter") && !has(i, "sendTo"),
    fields: wayOutFields,
    links: (i) => (steered(i) ? [{ label: "Open SD-WAN", to: "/sdwan" }] : []),
  },
  {
    key: "sender",
    title: "Source NAT",
    about: "Changes the source address that the other side sees (SNAT, masquerade).",
    fits: (i) => (i.action === "allow" || i.action === "continue") && i.to !== "firewall" && !has(i, "apps") && !has(i, "webFilter") && !pooled(i),
    start: { "sender.use": "outgoing" },
    fields: senderFields.map((f) => (f.key === "sender.use" ? { ...f, none: undefined } : f)),
  },
  {
    key: "guard",
    title: "DoS protection",
    about: "Limits what each source address may open, against floods and port scans. With the action Continue, the limits also hold for traffic that no policy allows.",
    fits: (i) => (i.action === "allow" || i.action === "continue") && !has(i, "apps"),
    start: { "guard.scans": 30 },
    fields: [
      { key: "guard.newPerMinute", label: "New connections a minute", type: "number", placeholder: "No limit" },
      { key: "guard.open", label: "Open connections", type: "number", placeholder: "No limit" },
      { key: "guard.scans", label: "Different targets a minute", type: "number", placeholder: "No limit", help: "Each address and port counts once. Whoever tries many is scanning. A web page can open dozens" },
      {
        key: "guard.then",
        label: "Above a limit",
        type: "choice",
        none: "Drop what is too much",
        options: () => [{ value: "block", label: "Block the source for a while" }],
        help: "Block drops all its new connections from this zone",
      },
      { key: "guard.minutes", label: "For how many minutes", type: "number", placeholder: "10", show: (i) => i["guard.then"] === "block" },
    ],
    links: (i) => (i["guard.then"] === "block" ? [{ label: "Blocked now", to: "/blocked" }] : []),
  },
  {
    key: "during",
    title: "Schedule",
    about: "The policy holds only at certain times. Outside them the policy is skipped. When the time of a policy that allows traffic ends, or that of one that refuses it begins, the open connections it is about end too. What another policy allows starts again by itself.",
    fits: (i) => !serves(i),
    fields: [{ key: "during", label: "Time ranges", type: "list", only: true, options: timeRanges }],
    links: (i) => list(i.during).map((t) => ({ label: `Open ${t}`, to: openAt("/time-ranges", "timeRanges", t) })),
  },
  {
    key: "tags",
    title: "Match tag",
    about: "The policy holds only for traffic that has a tag.",
    fits: (i) => !serves(i),
    fields: [{ key: "tags", label: "Tags", type: "list", only: true, options: tagOptions, help: "One of them is enough. Tagging rules and policies set tags" }],
    links: () => [{ label: "Open traffic tags", to: "/tags" }],
  },
  {
    key: "dscp",
    title: "Match DSCP",
    about: "The policy holds only for packets with a priority mark. Programs, phones and switches write such a mark (DSCP) into their packets. The first packet of a connection counts.",
    fits: (i) => !serves(i),
    fields: [{ key: "dscp", label: "Marks", type: "list", only: true, options: priorities, help: "One of them is enough" }],
  },
  {
    key: "setTag",
    title: "Set tag",
    fits: (i) => i.action === "allow" && !serves(i),
    fields: [{ key: "setTag", label: "Tag", type: "choice", options: tagOptions, help: "For speed limits and the priority of packets. The route is chosen before, so use a tagging rule for that" }],
    links: () => [{ label: "Open traffic tags", to: "/tags" }],
  },
  {
    key: "addSourceTo",
    also: ["addSourceMinutes"],
    title: "Add source to address object",
    about: "Keeps the source address in a dynamic address object for a while, which other policies can use.",
    fits: (i) => i.action !== "continue" && !serves(i),
    fields: [
      { key: "addSourceTo", label: "Add it to", type: "choice", options: dynamicObjects, help: "For example to block port scanners for a day with another policy" },
      { key: "addSourceMinutes", label: "For how many minutes", type: "number", placeholder: "60" },
    ],
    links: (i) => (i.addSourceTo ? [{ label: `Open ${String(i.addSourceTo)}`, to: openAt("/addresses", "addresses", i.addSourceTo) }] : []),
  },
];

// Parts can share a field, and each counts once.
const every = [...new Map(parts.flatMap((p) => p.fields).map((f) => [f.key, f])).values()];
const inPart = (p: Part, key: string) => key === p.key || key.startsWith(`${p.key}.`) || !!p.also?.includes(key);
const uses = (p: Part, i: Item) => (p.way ? sending(i) === p.key : Object.keys(i).some((k) => inPart(p, k) && filled(i[k])));
const without = (i: Item, drop: (key: string) => boolean) => Object.fromEntries(Object.entries(i).filter(([k]) => !drop(k)));

/** What an action has no use for. A refused connection goes nowhere, and a rule set has its own policies. */
function fitting(i: Item): Item {
  if (i.action === "apply") return without(i, (k) => !["name", "description", "disabled", "from", "to", "action", "ruleSet"].includes(k));
  const no = refuses(i) ? ["sendTo.address", "sendTo.pool", "reverseProxy", "webFirewall", "signIn", "ips", "antivirus", "webFilter", "tls", "ai", "companyAccounts", "bandwidth", "wayOut", "sender", "guard", "setTag"] : i.action === "continue" ? ["webFirewall", "signIn", "ips", "antivirus", "webFilter", "tls", "ai", "companyAccounts", "setTag", "addSourceTo"] : [];
  const unfit = parts.filter((p) => no.includes(p.key) || (p.key === "webFirewall" && !asked(i, "https", "http")) || (p.key === "signIn" && !asked(i, "https")));
  // Only for a pool does the firewall answer itself.
  const forwarded = !pooled(i) && !!i["sendTo.address"];
  return without(i, (k) => k === "ruleSet" || (!alone(i) && (k === "sendTo.pool" || poolKeys.includes(k))) || (forwarded && ["mode", "certificate", "hostNames", "path", "redirectHttp"].some((x) => k === `sendTo.${x}`)) || unfit.some((p) => inPart(p, k)) || (k === "logKeyword" && !i.log));
}

/** Puts a changed or new policy in its place. old is its name until now, next says where a new one goes. */
export function place(c: Config, item: Item, old?: string, next?: { to: string; below: boolean }) {
  const i = old === undefined ? -1 : c.policies.findIndex((p) => p.name === old);
  if (old !== undefined && i < 0) throw new Error("This policy does not exist any more. Close this and add it again if you still need it.");
  const p = { ...item, name: old ?? item.name } as unknown as Config["policies"][number];
  if (i >= 0) c.policies[i] = p;
  else if (next && c.policies.some((x) => x.name === next.to)) c.policies.splice(c.policies.findIndex((x) => x.name === next.to) + (next.below ? 1 : 0), 0, p);
  // One for any zone stands above the groups on the page of policies, so it also has to come first.
  else if (!p.from || (!p.to && !p.sendTo)) c.policies.splice(c.policies.findIndex((x) => x.from && (x.to || x.sendTo)) >>> 0, 0, p);
  // One that decides nothing would never be asked below one that allows everything.
  else if (p.action === "continue") c.policies.splice(c.policies.findIndex((x) => x.action !== "continue" && x.from === p.from && x.to === p.to) >>> 0, 0, p);
  else c.policies.push(p);
}

/** A policy as the configuration keeps it. */
const tidy = (i: Item): Item => ({ from: "", to: "", ...unflatten(Object.fromEntries(Object.entries(fitting(i)).filter(([k, v]) => filled(v) || k === "from" || k === "to")), every) });

const sourcesField: Field = { key: "sources", label: "Sources", type: "list", only: true, options: names("addresses"), any: "Any address" };
const usersField = (i: Item): Field => ({ key: "users", label: "Users and groups", type: "list", only: true, options: people, any: signsIn(i) ? "Everyone who can sign in" : "Anyone" });
const destinationsField = (served: boolean): Field => ({ key: "destinations", label: served ? "Arrives at" : "Destinations", type: "list", only: true, options: names("addresses"), any: served ? "Any address of the firewall" : "Any address" });
const servicesField = (served: boolean): Field => ({ key: "services", label: "Services", type: "list", only: true, options: serviceOptions, any: served ? "Choose what to publish" : "Any service" });
const appsField = (apps: Parameters<typeof appChoices>[0]): Field => ({ key: "apps", label: "Apps", type: "list", only: true, options: making((c) => appChoices(apps, c), "apps"), any: "Any app" });
const takesUsers = (i: Item) => !serves(i) || signsIn(i) || has(i, "users");
const takesApps = (i: Item, served: boolean, limited: boolean) => has(i, "apps") || (!served && i.to !== "firewall" && (i.action !== "continue" || limited) && !has(i, "wayOut") && !has(i, "sender"));
const withAction = (i: Item, action: string): Item => ({ ...i, action, ...(action === "continue" && !["bandwidth", "sendTo", "sender", "wayOut"].some((k) => has(i, k)) ? { log: true } : {}) });

const actions = [
  { value: "allow", label: "Allow" },
  { value: "deny", label: "Deny" },
  { value: "reject", label: "Reject" },
  { value: "continue", label: "Continue" },
  { value: "apply", label: "Jump to rule set" },
];
const meaning: Record<string, string> = {
  allow: "",
  deny: "Drops the traffic without an answer.",
  reject: "Refuses the traffic and tells the sender.",
  continue: "Leaves the decision to the policies below. It can write to the log, and set traffic shaping, a port forward, source NAT or policy routing.",
  apply: "Runs the policies of the set here, then goes on with the policies below.",
};

/**
 * The dialog of one policy, also of one in a rule set. initial can hold what is
 * known already, such as from an entry of the log.
 */
export function PolicyDialog({ title, initial, config, problems = [], path = [], taken, inSet = false, website = false, isNew, onSave, onDelete, onClose, back, children }: {
  title: string;
  initial: Item;
  config: Config;
  problems?: Problem[];
  path?: string[];
  taken: string[];
  /** Zones can be left empty there, and it cannot apply another set. */
  inSet?: boolean;
  /** For a policy that sends visitors to a pool, and leaves out what does not fit one. */
  website?: boolean;
  isNew: boolean;
  onSave: (item: Item) => Promise<unknown>;
  /** Shows a button that deletes the policy. */
  onDelete?: () => unknown;
  onClose: () => void;
  /** Where the page is that shows this policy, for the way back. */
  back: (name: string) => string;
  children?: ReactNode;
}) {
  const apps = useApps();
  const go = useNavigate();
  // On top of another dialog, leaving the page would lose what that one holds.
  const visited = !!useContext(Making);
  const [item, setItem] = useState(() => opened(initial));
  const latest = useRef(item);
  const changed = useRef(isNew);
  const [added, setAdded] = useState<string[]>([]);
  // It stays while somebody empties its fields.
  const [way, setWay] = useState(() => sending(item));
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const set = (next: Item) => {
    changed.current = true;
    latest.current = next;
    setItem(next);
  };
  const erase = async () => {
    setSaving(true);
    try {
      await onDelete?.();
    } catch (e) {
      setError((e as Error).message);
    }
    setSaving(false);
  };
  const naming = useNaming({ of: isNew && !initial.name ? "policies" : undefined, config, taken });
  const save = async (then?: string) => {
    (document.activeElement as HTMLElement | null)?.blur(); // a list takes what is typed
    const now = latest.current;
    const name = naming.name(fitting(now));
    if (!name) return setError("Enter a name");
    if (taken.includes(name)) return setError(`${name} already exists`);
    const bare = mine.find((p) => p.needs && p.fits(now) && !p.needs[0].some((k) => filled(now[k])));
    if (bare) return setError(bare.needs![1]);
    setSaving(true);
    try {
      if (changed.current || !then) await onSave(tidy({ ...now, name }));
      onClose();
      if (then) void go(then, { state: { back: { to: back(name), label: `Policy ${name}` } } });
    } catch (e) {
      setError((e as Error).message);
      setSaving(false);
    }
  };
  const before = opened(initial);
  const input = (f: Field, shown = item) => (
    <div key={`${f.key} ${f.label}`} data-field={f.key} className="min-w-0">
      <Input
        field={f}
        item={shown}
        config={config}
        onChange={(v) => set({ ...latest.current, [f.key]: v })}
        problems={path.length && same(item[f.key], before[f.key]) ? problems.filter((p) => samePath(p.path, [...path, ...f.key.split(".")])).map((p) => p.message) : []}
      />
    </div>
  );
  // All that belongs to a pool shows before one is chosen.
  const seen = way && way !== "sendTo.address" && !pooled(item) ? { ...item, "sendTo.pool": "?" } : item;
  const fields = (of: Field[]) => of.filter((f) => f.show?.(seen) ?? true).map((f) => input(f));
  const apply = item.action === "apply";
  const mine = parts.filter((p) => !apply && (p.way ? way === p.key : added.includes(p.key) || uses(p, item)) && !(refuses(item) && !p.fits(seen)));
  const more = apply ? [] : parts.filter((p) => !mine.includes(p) && p.fits(seen) && !(p.way && way));
  const anyZone = inSet || item.action === "continue";
  const none = inSet ? "Where the set is applied" : "Any zone";
  const served = !!way;
  const limited = has(item, "bandwidth") || added.includes("bandwidth");
  const zones = names("zones");
  const grid = "grid gap-x-4 gap-y-3 md:grid-cols-3";
  const shown = path.length ? problems.filter((p) => samePath(p.path, path) && !every.some((f) => mine.some((m) => m.fields.includes(f)) && samePath(p.path, [...path, ...f.key.split(".")])) && ![nameField, descriptionField].some((f) => p.path[path.length] === f.key)) : [];
  const general = shown.filter((p) => !["from", "to", "sources", "destinations", "users", "services", "apps", "ruleSet"].includes(p.path[path.length] ?? ""));
  const log = (
    <>
            {!apply && (
              <Check checked={item.log === true} onChange={(e) => set({ ...latest.current, log: e.target.checked || undefined })}>
                Log new connections
              </Check>
            )}
            {!apply && !!item.log && (
              <label className="flex min-w-0 items-center gap-2 text-sm">
                <span className="shrink-0">with the keyword</span>
                <input className="field max-w-44" value={String(item.logKeyword ?? "")} placeholder="None" onChange={(e) => set({ ...latest.current, logKeyword: e.target.value || undefined })} />
              </label>
            )}
    </>
  );
  const off = (
            <div className="ml-auto">
              <Check checked={item.disabled === true} onChange={(e) => set({ ...latest.current, disabled: e.target.checked || undefined })}>
                {disabledField.label}
              </Check>
            </div>
  );
  return (
    <Dialog title={title} onClose={onClose} wide>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          e.stopPropagation();
          void save();
        }}
      >
        <div className={`${website ? "space-y-3" : "space-y-4"} [&_.field]:py-2`}>
          {error && <Notice tone="bad">{error}</Notice>}
          {general.map((p) => (
            <Notice key={p.message} tone="bad">
              {p.message}
            </Notice>
          ))}
          <div className={grid}>
            {naming.wrap(isNew ? nameField : { ...nameField, help: undefined }, fitting(item), input)}
            <div className="md:col-span-2">{input(descriptionField)}</div>
          </div>
          {website && (
            <fieldset className="grid gap-x-4 gap-y-3 border-t border-line pt-3.5 md:grid-cols-4">
              <legend className="sr-only">Who may visit it</legend>
              {input({ key: "from", label: "From zone", type: "choice", options: zones })}
              {input(sourcesField)}
              {input(destinationsField(true))}
              {input(servicesField(true))}
              {has(item, "to") && input({ key: "to", label: "Zone of the servers", type: "choice", none: "Found by their address", options: zones })}
              {takesUsers(seen) && input(usersField(seen))}
            </fieldset>
          )}
          {!website && <fieldset className={`${grid} border-t border-line pt-3.5`}>
            <legend className="sr-only">Which traffic</legend>
            <div className="min-w-0 space-y-3">
              {input({ key: "from", label: "From zone", type: "choice", options: zones, none: anyZone ? none : undefined })}
              {!apply && input(sourcesField)}
              {!apply && takesUsers(seen) && input(usersField(seen))}
            </div>
            <div className="min-w-0 space-y-3">
              {input({
                key: "to",
                label: served ? "Zone of the servers" : "To zone",
                type: "choice",
                none: served ? "Found by their address" : anyZone ? none : undefined,
                options: making((c, i) => [...zones(c, i), ...(served ? [] : [{ value: "firewall", label: "This firewall itself" }])], "zones"),
              })}
              {!apply && input(destinationsField(served))}
            </div>
            <div className="min-w-0 space-y-3">
              {apply ? (
                input({ key: "ruleSet", label: "Rule set", type: "choice", options: ruleSets })
              ) : (
                <>
                  {input(servicesField(served))}
                  {takesApps(item, served, limited) && input(appsField(apps.data))}
                </>
              )}
            </div>
          </fieldset>}
          {!website && <div className="flex flex-wrap items-center gap-x-6 gap-y-3 border-t border-line pt-3.5">
            <Choice label="Action" value={String(item.action)} options={actions.filter((a) => !inSet || a.value !== "apply")} onChange={(action) => set(withAction(latest.current, action))} />
            {log}
            {apply && !!item.ruleSet && !visited && (
              <OpenLink label={`Open ${String(item.ruleSet)}`} onClick={() => void save(openAt("/rule-sets", "ruleSets", item.ruleSet))} />
            )}
            {off}
            {meaning[String(item.action)] && <p className="w-full text-xs text-soft">{meaning[String(item.action)]}</p>}
          </div>}
          {mine.map((p) => (
            <section key={p.key} aria-label={p.title} data-part={p.key} className="rounded-md border border-line px-4 py-3">
              <div className="mb-2.5 flex flex-wrap items-center gap-x-4 gap-y-1">
                <span className="mr-auto flex items-center gap-1.5">
                  <h3 className="font-medium">{p.title}</h3>
                  {p.about && !website && <Help title={p.title} about={p.about} />}
                </span>
                {!visited && p.links?.(item).map((l) => <OpenLink key={l.to} label={l.label} onClick={() => void save(l.to)} />)}
                {!(website && p.way) && <IconButton
                  label={`Remove: ${p.title}`}
                  onClick={() => {
                    setAdded(added.filter((k) => k !== p.key));
                    if (p.way) setWay(undefined);
                    // What only works for a website goes with its reverse proxy.
                    const gone = [p, ...parts.filter((x) => p.key === "reverseProxy" && ["webFirewall", "signIn"].includes(x.key))];
                    set(without(latest.current, (k) => gone.some((x) => inPart(x, k))));
                  }}
                >
                  <X size={16} />
                </IconButton>}
              </div>
              <div className={p.key === "reverseProxy" ? "grid gap-x-4 gap-y-3 md:grid-cols-2 lg:grid-cols-4" : grid}>{fields(p.fields)}</div>
              {!p.fits(seen) && <p className="mt-2 text-xs text-warn">This does not go together with the rest of the policy. Remove it, or change what stands above.</p>}
            </section>
          ))}
          {(more.length > 0 || website) && (
            <div className="flex flex-wrap items-center gap-2">
              {more.length > 0 && <span className="text-sm text-soft">Add</span>}
              {more.map((p) => (
                <button
                  key={p.key}
                  type="button"
                  className="inline-flex items-center gap-1.5 rounded-md border border-dashed border-line px-3 py-1.5 text-sm hover:bg-hover"
                  onClick={() => {
                    setAdded([...added, p.key]);
                    // The web firewall brings the reverse proxy along, which both need.
                    const proxy = p.key === "webFirewall" && !way ? parts.find((x) => x.key === "reverseProxy") : undefined;
                    const to = proxy ?? p;
                    if (to.way) setWay(to.key as Way);
                    const services = to.key === "reverseProxy" && !has(item, "services") ? { services: ["https"] } : {};
                    set({ ...latest.current, ...services, ...proxy?.start, ...p.start });
                  }}
                >
                  <Plus size={14} aria-hidden /> {p.title}
                </button>
              ))}
              {website && log}
              {website && off}
            </div>
          )}
          {children}
          {!isNew && !inSet && <Uses collection="policies" name={String(initial.name)} />}
        </div>
        <div className="sticky bottom-0 z-10 -mx-6 mt-4 -mb-6 flex justify-end gap-2 border-t border-line bg-raised px-6 py-3">
          {onDelete && (
            <Button look="danger" className="mr-auto" disabled={saving} onClick={() => void erase()}>
              Delete
            </Button>
          )}
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit" disabled={saving} onMouseDown={(e) => e.preventDefault()}>
            Save to draft
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export type Spot = "sources" | "destinations" | "services" | "action" | "checks";
const spots: Record<Spot, string> = { sources: "Source", destinations: "Destination", services: "Service or app", action: "Action", checks: "Security profiles and log" };
/** What the list changes itself. The other parts need more explanation than fits there. */
const quick: [part: string, label: string, none?: string][] = [["ips", "Intrusion prevention"], ["antivirus", "Malware scanning", "Do not scan"], ["webFilter", "Web filter"], ["tls", "SSL inspection", "Leave them closed"], ["bandwidth", "Traffic shaping"], ["during", "Schedule"]];

/** Changes one cell of the list, next to that cell, and not the rest of the policy. */
export function QuickEdit({ spot, near, policy, config, onSave, onMore, onClose }: {
  spot: Spot;
  near: DOMRect;
  policy: Item;
  config: Config;
  onSave: (item: Item) => Promise<unknown>;
  /** Opens the dialog with everything, and with what changed here. */
  onMore: (item: Item) => void;
  onClose: () => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const apps = useApps();
  const before = useRef(flatten(policy, every));
  const [item, setItem] = useState(before.current);
  const latest = useRef(item);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const [place, setPlace] = useState({ left: near.left, top: near.bottom });
  useLayoutEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (!d.open) d.showModal();
    // Below the cell, or as far down as the screen goes.
    const fit = () => setPlace({ left: Math.max(8, Math.min(near.left - 8, window.innerWidth - d.offsetWidth - 8)), top: Math.max(8, Math.min(near.top - 6, window.innerHeight - d.offsetHeight - 8)) });
    fit();
    const o = new ResizeObserver(fit);
    o.observe(d);
    window.addEventListener("resize", fit);
    return () => {
      o.disconnect();
      window.removeEventListener("resize", fit);
    };
  }, []);
  const set = (next: Item) => {
    latest.current = next;
    setItem(next);
  };
  const save = async () => {
    (document.activeElement as HTMLElement | null)?.blur(); // a list takes what is typed
    setSaving(true);
    try {
      if (latest.current !== before.current) await onSave(tidy(latest.current));
      onClose();
    } catch (e) {
      setError((e as Error).message);
      setSaving(false);
    }
  };
  const served = has(item, "sendTo");
  const fields: Field[] =
    spot === "sources" ? [sourcesField, ...(takesUsers(item) ? [usersField(item)] : [])]
    : spot === "destinations" ? [destinationsField(served)]
    : spot === "services" ? [servicesField(served), ...(takesApps(item, served, has(item, "bandwidth")) ? [appsField(apps.data)] : [])]
    : spot === "checks" ? quick.flatMap(([key, label, none]) => {
        const p = parts.find((x) => x.key === key)!;
        return p.fits(item) || has(item, key) ? p.fields.map((f) => ({ ...f, label, help: undefined, none: none ?? f.none })) : [];
      })
    : [];
  const kept = fitting(item);
  const lost = spot === "action" ? parts.filter((p) => uses(p, item) && !uses(p, kept)).map((p) => p.title) : [];
  return (
    <dialog
      ref={ref}
      aria-label={`${spots[spot]} of ${String(policy.name)}`}
      className="az-modal fixed m-0 w-[min(340px,calc(100vw-16px))] overflow-visible! p-0 not-open:hidden backdrop:bg-transparent! backdrop:backdrop-filter-none!"
      style={place}
      onClose={(e) => e.target === ref.current && onClose()}
      onCancel={(e) => e.target !== ref.current && e.stopPropagation()}
      // A click next to it closes it, unless that would lose something.
      onPointerDown={(e) => e.target === ref.current && latest.current === before.current && onClose()}
    >
      <form
        className="space-y-3 p-4 [&_.field]:py-1.5"
        onPointerDown={(e) => e.stopPropagation()}
        onSubmit={(e) => {
          e.preventDefault();
          e.stopPropagation();
          void save();
        }}
      >
        {error && <Notice tone="bad">{error}</Notice>}
        {spot === "action" && (
          <div role="radiogroup" aria-label="Action" className="space-y-1">
            {actions.filter((a) => a.value !== "apply").map((a) => (
              <label key={a.value} className={`flex cursor-pointer items-start gap-2.5 rounded-md px-2.5 py-2 hover:bg-hover ${item.action === a.value ? "bg-[var(--az-selected-bg)]" : ""}`}>
                <input type="radio" name="action" autoFocus={item.action === a.value} className="mt-1 accent-[var(--color-accent)]" checked={item.action === a.value} onChange={() => set(withAction(before.current, a.value))} />
                <span>
                  <span className="block text-sm font-medium text-ink">{a.label}</span>
                  <span className="block text-xs text-soft">{meaning[a.value] || "Lets the traffic through."}</span>
                </span>
              </label>
            ))}
            {lost.length > 0 && <p className="px-2.5 pt-1 text-xs text-warn">This removes from the policy: {lost.join(", ")}</p>}
          </div>
        )}
        {fields.map((f) => (
          <div key={f.key} data-field={f.key}>
            <Input field={f} item={item} config={config} onChange={(v) => set({ ...latest.current, [f.key]: v })} />
          </div>
        ))}
        {spot === "checks" && (
          <Check checked={item.log === true} onChange={(e) => set({ ...latest.current, log: e.target.checked || undefined })}>
            Log new connections
          </Check>
        )}
        <div className="flex items-center gap-2 border-t border-line pt-3">
          <button type="button" className="mr-auto text-sm text-link hover:underline" onClick={() => onMore(latest.current === before.current ? policy : tidy(latest.current))}>
            Everything…
          </button>
          <Button className="py-1.5!" onClick={onClose}>Cancel</Button>
          <Button look="main" className="py-1.5!" type="submit" disabled={saving} onMouseDown={(e) => e.preventDefault()}>
            Save to draft
          </Button>
        </div>
      </form>
    </dialog>
  );
}

/** Leads to the settings of something in the dialog, which it saves first. */
const OpenLink = ({ label, onClick }: { label: string; onClick: () => void }) => (
  <button type="button" title="Saves this policy to the draft and opens the page" className="inline-flex items-center gap-1 text-sm text-link hover:underline" onClick={onClick}>
    {label} <ArrowUpRight size={14} aria-hidden />
  </button>
);
