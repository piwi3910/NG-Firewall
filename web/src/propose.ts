import type { Config } from "./api";

type Item = Record<string, unknown>;

/** What a list takes as a name, where that is not 31 letters, digits, - and _. */
const limits: Record<string, number> = { interfaces: 15, vrfs: 15, "virtualMachines.disks": 16, "aiGateway.models": 128, projects: 20 };
/** Names of containers also become names of hosts. */
const strict = ["hostDevices", "containers", "virtualMachines", "virtualMachines.disks", "containers.companions", "containers.sharedDirectories", "containers.hosts", "containers.virtualFunctions", "installedApps", "dhcp.reservations", "dns.hosts", "projects"];
/** Names that something outside the firewall knows as well. They stay as they are, and get no number. */
const exact = ["dns.encryptedForwarders", "dnsFilter.rpz", "dnsFilter.catalogs"];

const some = (v: unknown): string => (v === undefined || v === null || v === false ? "" : String(v));
const list = (v: unknown) => (Array.isArray(v) ? v.map(some).filter(Boolean) : []);
/** A property, also one of a property, whether the form keeps it flat or not. */
const at = (i: Item, key: string): unknown => {
  if (i[key] !== undefined) return i[key];
  const [outer, inner] = key.split(".") as [string, string?];
  return inner === undefined ? undefined : (i[outer] as Item | undefined)?.[inner];
};

/** Any text as a part of a name. */
const word = (s: unknown) =>
  some(s)
    .normalize("NFKD")
    .replace(/[\u0300-\u036f'’]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, "-")
    .replace(/^[-_]+|[-_]+$/g, "");

/** Two names of a list, or the first one and that there are more. */
const few = (v: unknown, say: (s: string) => string = word) => {
  const all = list(v).map(say).filter(Boolean);
  return all.length > 2 ? `${all[0]}-and-more` : all.join("-");
};

/** Puts the parts together. Where that is too long, the longest part loses its end. */
function join(parts: unknown[], most = 31): string {
  const all = parts.map(word).filter(Boolean);
  const length = () => all.join("-").length;
  const to = all.indexOf("to", 1);
  if (length() > most && to > 0) all.splice(to, 1);
  while (length() > most) {
    // Whole words go first.
    const cut = all.map((p) => p.replace(/-and-more$|[-_][^-_]+$/, ""));
    const some = all.some((p, n) => cut[n] !== p);
    const i = all.reduce((best, p, n) => ((!some || cut[n] !== p) && (best < 0 || p.length > all[best]!.length) ? n : best), -1);
    all[i] = some ? cut[i]! : all[i]!.slice(0, -1);
  }
  return all.join("-");
}

const isAddress = (s: string) => /^[0-9.]+([/-][0-9.]+)?$/.test(s) || (s.includes(":") && /^[0-9a-f:.]+([/-][0-9a-f:.]+)?$/i.test(s));

/** The name that the configuration has for an address already. */
function known(c: Config, address: string): string {
  const same = (a?: string) => a === address;
  return some(
    c.devices?.find((d) => d.addresses?.some(same))?.name ??
      c.allocations?.find((a) => same(a.address))?.name ??
      c.dhcp?.flatMap((d) => d.reservations ?? []).find((r) => same(r.address))?.name ??
      c.dns?.hosts?.find((h) => same(h.address) || same(h.ipv6))?.name.split(".")[0],
  );
}

/** An address, a network, a range or a host name in words. Names may not begin with a digit. */
const place = (s: string, c: Config): string => {
  const v = s.trim();
  if (!isAddress(v)) return word(host(v));
  const single = v.replace(v.includes(":") ? /\/128$/ : /\/32$/, "");
  return word(known(c, single)) || `${single.includes("/") ? "net" : single.includes("-") ? "range" : "host"}-${word(single)}`;
};

/** The host in a web address, which may hold a key elsewhere. */
function host(s: string): string {
  const v = s.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").replace(/[/?#].*$/, "").replace(/^.*@/, "");
  if (v.startsWith("[")) return v.slice(1).split("]")[0]!;
  return v.split(":").length === 2 ? v.split(":")[0]! : v;
}
/** The same when it may be an address. */
const server = (s: unknown, c: Config) => {
  const v = some(s).trim();
  return v && place(isAddress(v) ? v : host(v), c);
};
/** The part of a host name that people know, such as google in accounts.google.com. */
const owner = (s: unknown) => {
  const parts = host(some(s)).split(".");
  return word(parts.length > 1 && !isAddress(parts.join(".")) ? parts.at(-2) : parts[0]);
};
/** The first free name of this kind, such as bridge2. */
const numbered = (base: string, taken: string[]) => {
  let n = 1;
  while (taken.includes(`${base}${n}`)) n++;
  return `${base}${n}`;
};
const namesOf = (l: { name: string }[] | undefined) => (l ?? []).map((x) => x.name);
/** The device with this hardware address. */
const byMac = (v: unknown, c: Config) => {
  const plain = (m: string) => m.toLowerCase().replaceAll("-", ":");
  return some(v) && c.devices?.find((d) => d.macs?.some((m) => plain(m) === plain(some(v))))?.name;
};
/** The next of some names, such as fw-2 after fw-1. */
const after = (s: string) => (/\d$/.test(s) ? s.replace(/\d+$/, (n) => String(Number(n) + 1)) : `${s}-2`);
/** The name of a program in an image, a chart or a file. */
const program = (s: unknown) => word(some(s).split("@")[0]!.split("/").at(-1)!.split(":")[0]);
const resolvers: Record<string, string> = { "9.9.9.9": "dns.quad9.net", "149.112.112.112": "dns.quad9.net", "1.1.1.1": "cloudflare-dns.com", "1.0.0.1": "cloudflare-dns.com", "8.8.8.8": "dns.google", "8.8.4.4": "dns.google", "94.140.14.14": "dns.adguard-dns.com", "94.140.15.15": "dns.adguard-dns.com" };
const backup = (i: Item, c: Config) => join([i.type, i.bucket || (i.server || i.url ? server(i.server || i.url, c) : "")]);

const countries = new Intl.DisplayNames(["en"], { type: "region" });
const plural = (s: string) => (/(phone|tablet|computer|server|printer|tv|speaker|camera|console)$/.test(s) ? `${s}s` : s);

const week = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"];
const daysIn = (v: unknown) => {
  const days = week.filter((d) => list(v).includes(d));
  const now = days.join();
  if (!days.length || days.length === 7) return "";
  if (now === week.slice(0, 5).join()) return "weekdays";
  if (now === week.slice(5).join()) return "weekend";
  const first = week.indexOf(days[0]!);
  return days.length > 2 && now === week.slice(first, first + days.length).join() ? `${days[0]}-to-${days.at(-1)}` : few(days);
};
const clock = (v: unknown) => some(v).replace(":", "");

/** What a policy does to whom. */
function policy(i: Item): string {
  const from = at(i, "from");
  const to = at(i, "to");
  const who = few(i.sources) || few(i.users) || word(from);
  const pool = word(at(i, "sendTo.pool") || at(i, "sendTo.reverseProxy")) || (at(i, "sendTo.address") ? few([at(i, "sendTo.address")], (s) => (isAddress(s) ? `host-${word(s)}` : word(s))) : "");
  const where = pool || few(i.destinations) || word(to);
  const what = i.action === "apply" ? word(i.ruleSet) : [few(i.services), few(i.apps)].filter(Boolean).join("-");
  const filled = (key: string) => Object.entries(i).some(([k, v]) => (k === key || k.startsWith(`${key}.`)) && v !== undefined && v !== "" && v !== false);
  if (!who && !where && !what) return "";
  const does =
    i.action === "deny" || i.action === "reject" ? "block" : i.action === "continue" ? (filled("bandwidth") ? "limit" : ["sendTo", "sender", "wayOut"].some(filled) ? "adjust" : "log") : "";
  const name = join([does, who, who && where && "to", where, what]);
  const when = `${name}-${few(i.during)}`;
  return list(i.during).length && when.length <= 31 ? when : name;
}

function address(i: Item, c: Config): string {
  switch (some(i.type) || "static") {
    case "static": {
      const all = list(i.values);
      return all.length > 1 ? join([place(all[0]!, c), "and-more"]) : all.length ? place(all[0]!, c) : "";
    }
    case "group":
      return join([few(i.members), list(i.members).length === 1 && "group"]);
    case "dns":
      return few(i.values, (v) => word(host(v)));
    case "feed":
      return word(i.catalog) || (i.url ? join(["list", host(some(i.url))]) : "");
    case "honeypot":
      return namesOf(c.addresses).includes("honeypot-senders") ? numbered("honeypot-senders-", namesOf(c.addresses)) : "honeypot-senders";
    case "dynamic":
      return numbered("dynamic", namesOf(c.addresses));
    case "interface":
      return list(i.interfaces).length ? join([few(i.interfaces), i.hostPart ? "device" : "network"]) : "";
    case "zone":
      return list(i.zones).length ? join([few(i.zones), "zone"]) : "";
    case "device": {
      const kinds = few(i.kinds, plural);
      return few(i.devices) || join([few(i.systems), kinds || (list(i.systems).length ? "devices" : "")]);
    }
    case "user":
      return list(i.users).length ? join([few(i.users), "devices"]) : "";
    case "country":
      return few(i.countries, (v) => word(countries.of(v) ?? v));
    case "tag":
      return list(i.tags).length ? join(["routes", few(i.tags)]) : "";
  }
  return "";
}

const tunnels: Record<string, string> = { bridge: "bridge", bond: "bond", pppoe: "pppoe", vxlan: "vxlan", geneve: "geneve", gre: "gre", ipip: "ipip", sit: "sit", "6rd": "sixrd", dslite: "dslite", "map-e": "mape", "map-t": "mapt", l2tp: "l2tp", wireguard: "vpn", tailscale: "tailscale", zerotier: "zerotier", cloudflared: "cloudflare", pangolin: "pangolin", ngrok: "ngrok", users: "users" };

/** The form for tunnels says kind, the one for interfaces says type. */
function port(i: Item, c: Config): string {
  const kind = some(i.kind ?? i.type);
  if (kind === "vlan") return i.vlanId ? `vlan${some(i.vlanId)}` : numbered("vlan", namesOf(c.interfaces));
  const other = host(some(i.remoteAddress));
  if (kind === "site") return other && !isAddress(other) ? join(["to", other.split(".")[0]], limits.interfaces) : numbered("site", namesOf(c.interfaces));
  return tunnels[kind] ? numbered(tunnels[kind], namesOf(c.interfaces)) : "";
}

function times(i: Item): string {
  const all = (i.periods as Item[] | undefined) ?? [];
  const p = all[0];
  if (!p) return "";
  const days = list(p.dates).length
    ? `${list(p.dates)[0]}${list(p.dates).length > 1 || all.length > 1 ? "-and-more" : ""}`
    : list(p.monthDays).length ? `day-${few(p.monthDays)}` : [few(p.weeks), daysIn(p.days)].filter(Boolean).join("-");
  const hours = p.start || p.end ? `${clock(p.start) || "0000"}-${clock(p.end) || "2400"}` : "";
  if (!days && !hours && !list(p.months).length) return "";
  return join([list(p.dates).length ? "on" : "", few(p.months), days || (hours && "daily"), hours]);
}

const targets = (i: Item) => ((i.targets as (Item | string)[] | undefined) ?? []).map((t) => (typeof t === "string" ? t.slice(t.indexOf("/") + 1) : some(t.model) || some(t.provider)));

/** What the settings of an entry say, for each list whose entries have a name of their own. */
const makers: Record<string, (i: Item, c: Config) => string> = {
  policies: policy,
  addresses: address,
  interfaces: port,
  "interfaces.ngrok.endpoints": (i, c) => (i.address ? join([server(i.address, c), ![80, 443].includes(Number(i.port || 80)) && i.port]) : ""),
  timeRanges: times,
  standards: (i) => (i.from || i.to ? join([i.from || "any", i.to && "to", i.to, "standard"]) : ""),
  ruleSets: (_, c) => numbered("rules", namesOf(c.ruleSets)),
  services: (i) => {
    if (i.protocol === "group") return list(i.members).length ? join([few(i.members), list(i.members).length === 1 && "group"]) : "";
    return list(i.ports).length ? join([i.protocol, few(i.ports)]) : ["tcp", "udp"].includes(some(i.protocol)) ? "" : join([i.protocol, "all"]);
  },
  zones: (i) => (list(i.interfaces).length ? few(i.interfaces) : ""),
  tags: (i) => (i.number ? `tag-${some(i.number)}` : ""),
  tagging: (i) => (i.tag ? join(["tag", few(i.sources) || i.from, few(i.services) || few(i.destinations) || few(i.dscp), "as", i.tag]) : ""),
  serverPools: (i, c) => {
    if (i.container || i.service) return word(some(i.container) || some(i.service).split("/").at(-1)!);
    const s = ((i.servers as Item[] | undefined) ?? []).filter((x) => x.address);
    if (!s.length) return "";
    return join([server(s[0]!.address, c), ![80, 443].includes(Number(s[0]!.port)) && s[0]!.port, s.length > 1 && "pool"]);
  },
  reverseProxies: (i) => (list(i.hostNames).length ? host(`https://${list(i.hostNames)[0]!.replace("*.", "")}`) : i.pool ? join(["site", i.pool]) : ""),
  networkTranslations: (i, c) => (i.inside || i.to ? join(["nat", i.inside ? place(some(i.inside), c) : i.from, i.to && "to", i.to]) : ""),
  vrfs: (i) => (list(i.interfaces).length ? join(["vrf", list(i.interfaces)[0]], limits.vrfs) : ""),
  "sdwan.lines": (i) => word(i.interface),
  "sdwan.qualities": (i) => join([i.latencyMs && `delay-${some(i.latencyMs)}`, i.jitterMs && `jitter-${some(i.jitterMs)}`, i.lossPercent !== undefined && i.lossPercent !== "" && `loss-${some(i.lossPercent)}`]),
  "sdwan.steering": (i) => (list(i.tags).length || list(i.bandwidths).length ? join([few(list(i.tags).length ? i.tags : i.bandwidths), list(i.lines).length || i.site ? "over" : "", list(i.lines)[0] ?? i.site]) : ""),
  "sdwan.sites": (i, c) => (list(i.networks).length ? join(["site", place(list(i.networks)[0]!, c)]) : ""),
  monitors: (i, c) => (i.target ? join([i.type, server(i.target, c), i.type === "tcp" && i.port]) : i.type === "ups" ? "ups" : ""),
  actions: (i, c) => {
    if (i.type === "alert") return "alert";
    if (i.type === "webhook") return i.url ? join(["call", host(some(i.url))]) : "";
    if (i.type === "reconnect") return i.interface ? join([i.type, i.interface]) : "";
    return i.object ? join([i.type === "remove-address" ? "remove" : "add", i.address && place(some(i.address), c), i.type === "remove-address" ? "from" : "to", i.object]) : "";
  },
  schedules: (i) => (list(i.actions).length ? join([few(i.actions), i.everyMinutes ? `every-${some(i.everyMinutes)}-min` : few(i.during) || daysIn(i.days), clock(i.time)]) : ""),
  "quarantine.rules": (i) => (list(i.triggers).length ? join([few(i.triggers), i.action]) : ""),
  "quarantine.overrides": (i, c) => (list(i.devices).length ? join([i.action, place(list(i.devices)[0]!, c), list(i.devices).length > 1 && "and-more"]) : ""),
  "watchdog.rules": (i, c) => {
    const looks = i.check === "module" ? i.module : i.check === "monitor" ? i.monitor : i.check === "container" ? i.container : server(i.target, c);
    if (!looks) return "";
    const repairs = { "restart-interface": i.restartInterface, "restart-container": i.restartContainer, "restart-module": i.restartModule, "restart-firewall": "firewall" }[some(i.action)];
    return i.action === "run-actions" ? join([few(i.run), "for", looks]) : join(["restart", repairs && repairs !== looks && repairs, repairs && repairs !== looks && "for", looks]);
  },
  subnets: (i, c) => (i.prefix ? place(some(i.prefix), c) : ""),
  allocations: (i, c) => {
    const device = byMac(i.mac, c);
    return i.use === "dhcp" || i.use === "reserved" ? join([i.use, i.address || i.subnet]) : word(device) || (i.address ? place(some(i.address), c) : "");
  },
  timeSources: (i, c) => (["server", "pool"].includes(some(i.type)) ? server(i.address, c) : i.type === "ptp" ? join(["ptp", i.interface]) : word(i.type)),
  bandwidths: (i) => join([i.downloadMbit && `down-${some(i.downloadMbit)}`, i.uploadMbit && `up-${some(i.uploadMbit)}`, (i.downloadMbit || i.uploadMbit) && i.share === "each" && "each", i.priority && `${some(i.priority)}-priority`]),
  controllers: (i) => word(i.type),
  // The address of a channel can be a secret, so it stays out of the name.
  alerts: (i) => word(i.type),
  notificationRules: (i) => (i.look === "log" || (i.log && !i.look) ? i.log ? join(["log", i.log]) : "" : list(i.events).length ? join([few(i.events), "to", few(i.to)]) : ""),
  "workloadBackup.destinations": backup,
  storageProfiles: (i, c) => join([i.server ? server(i.server, c) : "", i.type]),
  // Two schedules with the same choice differ in when they run.
  "workloadBackup.schedules": (i) => join([few([...list(i.containers), ...list(i.virtualMachines)]) || "all", few(i.during) || daysIn(i.days) || "daily", clock(i.time)]),
  backups: backup,
  "ips.sources": (i) => (i.url ? word(host(some(i.url))) : ""),
  "dnsFilter.lists": (i) => (i.url ? join([i.kind, host(some(i.url))]) : ""),
  "dnsFilter.groups": (i, c) => (list(i.networks).length ? few(i.networks, (v) => place(v, c)) : ""),
  "dnsFilter.rewrites": (i) => word(i.domain),
  "dnsFilter.upstreams": (i, c) => (i.tlsName || i.url ? owner(i.tlsName || i.url) : server(i.address, c)),
  "aiGateway.providers": (i, c) => (i.type === "other" ? server(i.address, c) : word(i.type)),
  // Programs ask for a model by this name, so it stays as the provider writes it.
  "aiGateway.models": (i) => {
    const first = (i.targets as (Item | string)[] | undefined)?.[0];
    const model = typeof first === "string" ? first.slice(first.indexOf("/") + 1) : some(first?.model);
    return /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,120}$/.test(model) ? model : "";
  },
  "aiGateway.profiles": (i) => few(i.users) || few(i.sources) || (list(i.models).length ? join(["only", few(i.models)]) : ""),
  "aiGateway.rules": (i) => {
    const which = few(i.promptClasses) || few(i.profiles) || few(i.models) || few(i.during);
    const to = few(targets(i));
    return i.refuse ? which && join(["refuse", which]) : to && join([which, "to", to]);
  },
  "aiGateway.toolServers": (i, c) => server(i.address, c),
  apps: (i) => few(i.domains, (v) => word(v.replace(/^\*\./, ""))),
  webFilters: (i) => (i.onlyAllowed ? join(["only", few(i.allow) || "allowed"]) : list(i.categories).length || list(i.block).length ? join(["no", few([...list(i.categories), ...list(i.block)])]) : ""),
  fileTypes: (i) => few(i.extensions) || few(i.members),
  domainLists: (i) => few(i.domains, (v) => word(v)) || few(i.members),
  tenantRestrictions: (i) => {
    const services = Array.isArray(i.services) ? (i.services as Item[]) : [];
    const domain = services.flatMap((s) => list(s.tenants)).find((t) => /^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(t));
    return domain ? join([word(domain.split(".").at(-2)!), "accounts"]) : services.length ? join([few(services.map((s) => s.service)), "accounts"]) : "";
  },
  "webFirewall.profiles": (i) => join([few(i.apps), i.level && `level-${some(i.level)}`]),
  "webFirewall.profiles.exceptions": (i) => (i.rule || i.field || i.path ? join(["allow", i.rule || i.field || i.path]) : ""),
  containers: (i) => program(i.image),
  "containers.companions": (i) => program(i.image),
  "containers.sharedDirectories": (i) => word(some(i.path).split("/").filter(Boolean).at(-1)),
  "containers.virtualFunctions": (i) => (Number(i.vlan) ? `vlan${Number(i.vlan)}` : ""),
  "containers.hosts": (i, c) => (i.address ? server(i.address, c) : ""),
  "virtualMachines.disks": () => "",
  hostDevices: (i) => word(some(i.description)).split("-").slice(0, 3).join("-") || (some(i.device).startsWith("bluetooth:") ? "bluetooth" : ""),
  virtualMachines: (i) => word(some(i.image || i.installer).split(/[?#]/)[0]!.split("/").at(-1)!.replace(/\.[a-z0-9]{2,5}$/i, "")).split("-").slice(0, 2).join("-"),
  dnsAccounts: (i) => word(i.provider),
  authorities: (i) => (i.type === "own" ? "own-authority" : owner(i.directory || i.service)),
  users: (i) => word(some(i.email).split("@")[0]),
  devices: (i) => join([few([i.user]), i.kind]) || (list(i.macs).length ? `device-${word(list(i.macs)[0]!.slice(9).replace(/[:-]/g, ""))}` : ""),
  "signIn.providers": (i, c) => owner(i.issuer || i.metadataUrl || i.ssoUrl) || server(i.server, c) || word(i.type),
  "telemetry.logServers": (i, c) => join([i.format !== "text" && i.format, server(i.host, c)]),
  "telemetry.flowCollectors": (i, c) => join(["flows", server(i.host, c)]).replace(/^flows$/, ""),
  sshServers: (i, c) => server(i.address, c),
  portalApps: (i, c) => word(i.label) || server(i.address, c),
  radiusServers: (i, c) => server(i.address, c),
  radiusClients: (i, c) => server(i.address, c),
  networkAccounts: (i) => (i.user ? join([i.user, "device"]) : i.vlan ? `vlan${some(i.vlan)}-device` : ""),
  groups: (i) => few(i.external) || (i.role ? `${word(i.role)}s` : list(i.access).filter((a) => a !== "none").length ? join([few(list(i.access).filter((a) => a !== "none")), "users"]) : list(i.members).length ? join([few(i.members), list(i.members).length === 1 && "group"]) : ""),
  // A public key ends with a comment, mostly the user and the computer it is from.
  "users.sshKeys": (i) => {
    const [type, , ...comment] = some(i.key).trim().split(/\s+/);
    return word(comment.join(" ").split("@").at(-1)) || (/^(ssh|ecdsa|sk)-/.test(type!) ? join([type!.replace(/^(sk-)?ssh-|^(sk-)?ecdsa.*|@.*$/g, "") || "ecdsa", "key"]) : "");
  },
  // client is the program that asks for the key.
  "users.tokens": (i) => word(i.client) || word(i.description) || (list(i.sections).length || i.role ? join([few(i.sections), i.role, "key"]) : ""),
  "aiGateway.promptClasses": (i) => word(list(i.examples)[0]).split("-").slice(0, 3).join("-"),
  kubernetesClusters: (i) => (i.zone ? join([i.zone, "cluster"]) : ""),
  certificates: (i) => word(some(list(i.domains)[0]).replace(/^\*\./, "")) || ((i.source ?? i.challenge) === "upload" ? "uploaded" : ""),
  "central.shared": (i) => (i.all ? "all-firewalls" : list(i.firewalls).length ? join([few(i.firewalls), "settings"]) : ""),
  "central.firewalls": () => "",
  // The first member is this firewall.
  "cluster.members": (_, c) => word(c.cluster?.members?.length ? after(c.cluster.members[0]!.name) : c.system?.hostname),
  "telemetry.snmp.users": () => "",
  "reverseProxies.routes": (i) => {
    const what = i.path ? word(i.path) : few(i.hostNames) || few(i.methods) || few(((i.headers ?? i.query) as Item[] | undefined)?.map((h) => h.name)) || few(i.sources) || (i.percent ? `${some(i.percent)}-percent` : "") || word(i.pool);
    return what && join([i.action === "redirect" ? "redirect" : i.action === "respond" ? "answer" : "", what]);
  },
  "reverseProxies.accounts": () => "",
  "serverPools.servers": (i, c) => server(i.address, c),
  "dhcp.reservations": (i, c) => word(byMac(i.mac, c)) || (i.address ? place(some(i.address), c) : i.mac ? `device-${word(some(i.mac).slice(9).replace(/[:-]/g, ""))}` : ""),
  "dns.hosts": (i, c) => (i.address || i.ipv6 ? place(some(i.address || i.ipv6), c) : ""),
  // It must be the name in the certificate of the server.
  "dns.encryptedForwarders": (i) => list(i.addresses).map((a) => resolvers[a]).find(Boolean) ?? "",
  "dnsFilter.views": (i, c) => {
    const base = list(i.cidrs).length ? few(i.cidrs, (v) => place(v, c)) : "inside";
    const used = (c.dnsFilter?.hosted ?? []).map((h) => h.name);
    let name = base;
    for (let n = 2; used.includes(`view/${some(i.zone)}/${name}`); n++) name = `${base}-${n}`;
    return name;
  },
  "dnsFilter.keys": () => "",
  // Another server gives these zones their names, unless they are made here.
  "dnsFilter.rpz": (i, c) => (i.source_type === "file" ? `rpz.${c.dns?.domain || "home.arpa"}` : ""),
  "dnsFilter.catalogs": (i, c) => (i.role === "producer" ? `catalog.${c.dns?.domain || "home.arpa"}` : ""),
  /** Files for Docker Compose and charts. */
  projects: (i) => {
    const text = some(i.text);
    const service = /^services:[^\S\n]*(?:#.*)?\n(?:[^\S\n]*(?:#.*)?\n)*[^\S\n]+["']?([\w.-]+)["']?:/m.exec(text)?.[1];
    return program(some(i.archive).replace(/-v?\d[\w.+-]*\.tgz$/, "") || i.chart) || word(/^name:\s*["']?([\w.-]+)/m.exec(text)?.[1] ?? service);
  },
  installedApps: (i) => word(i.app),
  // Devices that connect to this firewall, or another firewall.
  vpnPeers: (i, c) => (i.who === "guest" ? "guest-phone" : i.who ? join([i.user, "phone"]) : i.endpoint ? server(i.endpoint, c) : i.user ? join([i.user, "device"]) : list(i.networks).length ? place(list(i.networks)[0]!, c) : ""),
};

/** What a name starts with while nothing is chosen that says more, followed by a number. */
const starts: Record<string, string> = {
  policies: "policy", addresses: "object", timeRanges: "time", standards: "standard", services: "service", zones: "zone", tags: "tag", tagging: "tagging",
  serverPools: "pool", "serverPools.servers": "server", "interfaces.ngrok.endpoints": "endpoint", reverseProxies: "site", "reverseProxies.routes": "route", "reverseProxies.accounts": "user", networkTranslations: "nat", vrfs: "vrf",
  "sdwan.lines": "line", "sdwan.qualities": "quality", "sdwan.sites": "site", "sdwan.steering": "steering", monitors: "monitor", actions: "action", schedules: "schedule", "watchdog.rules": "watch", "quarantine.rules": "rule", "quarantine.overrides": "override",
  subnets: "subnet", allocations: "address", timeSources: "time", bandwidths: "bandwidth", controllers: "controller", alerts: "channel", notificationRules: "rule",
  "workloadBackup.destinations": "backup", storageProfiles: "nas", "workloadBackup.schedules": "backup", backups: "backup", "ips.sources": "source",
  "dnsFilter.lists": "list", "dnsFilter.groups": "group", "dnsFilter.rewrites": "rewrite", "dnsFilter.upstreams": "upstream", "dnsFilter.views": "view", "dnsFilter.keys": "key",
  "aiGateway.providers": "provider", "aiGateway.profiles": "profile", "aiGateway.rules": "rule", "aiGateway.promptClasses": "class", "aiGateway.toolServers": "tools",
  apps: "app", webFilters: "filter", fileTypes: "files", domainLists: "domains", tenantRestrictions: "tenants", "webFirewall.profiles": "profile", "webFirewall.profiles.exceptions": "exception",
  containers: "container", "containers.companions": "companion", "containers.sharedDirectories": "data", "containers.hosts": "host", "containers.virtualFunctions": "lan", virtualMachines: "machine", hostDevices: "device", "virtualMachines.disks": "disk",
  dnsAccounts: "account", authorities: "authority", certificates: "certificate", users: "user", "users.sshKeys": "key", "users.tokens": "key", groups: "group", devices: "device", networkAccounts: "account",
  "signIn.providers": "provider", "telemetry.logServers": "log", "telemetry.flowCollectors": "flows", "telemetry.snmp.users": "monitor", sshServers: "server", portalApps: "app", radiusClients: "client", radiusServers: "radius",
  vpnPeers: "device", kubernetesClusters: "cluster", "central.shared": "shared", "central.firewalls": "firewall", "cluster.members": "member",
  "dhcp.reservations": "device", "dns.hosts": "host", projects: "project", installedApps: "app",
};

/** The lists that get a suggestion, for the test that looks for those without one. */
export const suggested = Object.keys(makers);

/** Names of other lists that mean something else in the same place. */
function others(of: string, c: Config): string[] {
  const plan = [...namesOf(c.addresses), ...namesOf(c.subnets), ...namesOf(c.allocations)];
  if (["addresses", "subnets", "allocations"].includes(of)) return plan;
  if (["interfaces", "vrfs"].includes(of)) return [...namesOf(c.interfaces), ...namesOf(c.vrfs), "lo", "all", "default"];
  if (of === "zones") return ["firewall"];
  if (of === "users") return namesOf(c.groups);
  if (of === "apps") return ["web", "unknown"];
  return [];
}

/**
 * A name for a new entry of a list, made from what is chosen in it. It is one that the
 * list takes and that is still free. While there is nothing to go by, it is a number, such
 * as zone1. Empty only where the name has to be the one that something else has.
 */
export function propose(of: string, item: Item, config: Config, taken: string[] = []): string {
  const most = limits[of] ?? 31;
  const used = new Set([...taken, ...others(of, config)]);
  let base = makers[of]?.(item, config);
  if (exact.includes(of)) return base && !used.has(base) ? base : "";
  base ||= word(item.description);
  if (of !== "aiGateway.models") {
    base = join([base], most);
    if (/^[^a-z]/.test(base)) base = join([`n-${base}`], most);
    if (strict.includes(of)) base = base.replaceAll("_", "-").replace(/-+/g, "-");
  }
  if (!base) return starts[of] ? numbered(starts[of], [...used]) : "";
  for (let n = 1; ; n++) {
    const end = n > 1 ? `-${n}` : "";
    const name = end ? base.slice(0, most - end.length).replace(/[-_]+$/, "") + end : base;
    if (!used.has(name)) return name;
  }
}
