import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Check, Trash2 } from "lucide-react";
import { type ReactNode, useEffect } from "react";
import { Link } from "react-router";
import { client, type Config, take, useAction, useDraft, useEdit, useRights, useStatus } from "../api";
import { Feature, turn } from "../feature";
import { choices, type Field } from "../form";
import { fixedObjects } from "../objects";
import { scope } from "../scope";
import { Button, Cell, IconButton, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { Section } from "./system";

const settings: Field[] = [
  { key: "intercept", label: "Also answer devices that ask another DNS server", type: "check", help: "This does not catch encrypted DNS" },
  {
    key: "answer",
    label: "Answer for a blocked name",
    type: "choice",
    none: "An address that leads nowhere",
    options: () => [
      { value: "no-such-name", label: "The name does not exist" },
      { value: "refused", label: "Refuse to answer" },
    ],
  },
  { key: "acceptTerms", label: "Accept lists that are only free for non-commercial use", type: "check", help: "Some categories need it" },
];

const kinds: Record<string, string> = {
  malware: "Malware",
  phishing: "Phishing",
  "ads-tracking": "Advertising and tracking",
  adult: "Adult",
  gambling: "Gambling",
  social: "Social media",
  "crypto-mining": "Crypto mining",
  piracy: "Piracy",
  drugs: "Drugs",
  "fake-news": "Fake news",
  dating: "Dating",
  games: "Games",
};

const suspicious: Field[] = [
  {
    key: "suspicious.action",
    label: "When a device does this",
    type: "choice",
    none: "Send an alert",
    options: () => [
      { value: "block", label: "Send an alert and stop the domain" },
      { value: "off", label: "Do not look for it" },
    ],
    help: "Stopping a domain works for everybody, and only for tunnels. Random names lead nowhere already. Firewall › Quarantine can also cut the device off",
  },
  { key: "suspicious.hours", label: "Hours that a domain stays stopped", type: "number", placeholder: "24", help: "After the last such question", show: (i) => i["suspicious.action"] === "block" },
  { key: "suspicious.ignore", label: "Never suspicious", type: "list", placeholder: "example.com", help: "Domains of programs that need many names, such as a virus scanner", show: (i) => i["suspicious.action"] !== "off" },
];

const fresh = { name: "Domains registered in the last 7 days", kind: "block" as const, url: "https://cdn.jsdelivr.net/gh/hagezi/nrd@latest/domains/nrd7.txt" };

type Filter = NonNullable<Config["dnsFilter"]>;
type Suspicious = NonNullable<Filter["suspicious"]>;

const filterOf = (c: Config) => (c.dnsFilter ??= {} as Filter);

/** Devices that no list would find. */
function Finds() {
  const found = useQuery({ queryKey: ["dns-finds"], queryFn: () => take(client.GET("/status/dns-finds")), refetchInterval: 10000 });
  const forget = useAction((f: { device: string; domain?: string }) => take(client.DELETE("/status/dns-finds", { params: { query: f } })));
  const edit = useEdit();
  const { operate } = useRights();
  const error = found.error ?? forget.error ?? edit.error;
  return (
    <Panel title="Suspicious devices in the last month">
      {error && <Notice tone="bad">{error.message}</Notice>}
      <Table sorts head={["Device", "What it did", "Last", ""]} empty="No device did anything suspicious.">
        {(found.data ?? []).map((f) => (
          <tr key={`${f.device} ${f.domain}`}>
            <Cell className="font-mono">{f.device}</Cell>
            <Cell>
              <p>{f.domain ? `Asked for ${f.names} different names below ${f.domain} in ten minutes. It may hide data in them` : `Tried ${f.names} random domains that do not exist in ten minutes, as malware does`}</p>
              <p className="font-mono text-xs break-all text-soft">{f.samples[0]}</p>
              {f.stoppedUntil && <Tag tone="warn">{`Stopped until ${when(f.stoppedUntil)}`}</Tag>}
            </Cell>
            <Cell sort={f.last}>{when(f.last)}</Cell>
            <Cell>
              {operate && (
                <div className="flex justify-end gap-2">
                  {f.domain && (
                    <Button
                      disabled={edit.isPending}
                      onClick={() =>
                        edit.mutate((c) => {
                          const s = (filterOf(c).suspicious ??= {} as Suspicious);
                          s.ignore = [...new Set([...(s.ignore ?? []), f.domain as string])];
                        })
                      }
                    >
                      <Check size={16} /> Never suspicious
                    </Button>
                  )}
                  <IconButton label={f.stoppedUntil ? `Forget this and answer ${f.domain} again` : "Forget this"} onClick={() => forget.mutate({ device: f.device, domain: f.domain })}>
                    <Trash2 size={16} />
                  </IconButton>
                </div>
              )}
            </Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

/** One of the lists in Nexora, offered here because attacks often use new domains. */
function NewDomains({ config }: { config: Config }) {
  const edit = useEdit();
  const { operate } = useRights();
  const on = Boolean(config.dnsFilter?.lists?.some((l) => l.url === fresh.url && !l.disabled));
  return (
    <Panel title="New domains">
      <div className="space-y-4 p-5">
        <p className="max-w-3xl text-sm text-soft">
          Many attacks use a domain that was registered days ago. This list has all of them from the last seven days, over two million, so it also stops new websites that are harmless. It takes about 200 MB of memory, so it may not suit a small board. Groups of devices only use it if you add it to them.
        </p>
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        <Button
          disabled={!operate || edit.isPending}
          onClick={() =>
            edit.mutate((c) => {
              const d = filterOf(c);
              const others = (d.lists ?? []).filter((l) => l.url !== fresh.url);
              d.lists = on ? others : [...others, fresh];
            })
          }
        >
          {on ? "Stop blocking new domains" : "Block new domains"}
        </Button>
      </div>
    </Panel>
  );
}

// For other firewalls, whose screens cannot be shown here.
const rules: Field[] = [
  {
    key: "categories",
    label: "Categories",
    type: "items",
    fresh: { for: "everyone" },
    fields: [
      { key: "name", label: "Kind of sites", type: "choice", options: () => Object.entries(kinds).map(([value, label]) => ({ value, label })) },
      {
        key: "for",
        label: "Block for",
        type: "choice",
        options: () => [
          { value: "everyone", label: "Everyone" },
          { value: "groups", label: "Groups that name it" },
        ],
      },
    ],
  },
  {
    key: "lists",
    label: "Your own lists",
    type: "items",
    fresh: { kind: "block" },
    fields: [
      { key: "name", label: "Name" },
      {
        key: "kind",
        label: "Names in it",
        type: "choice",
        options: () => [
          { value: "block", label: "Block" },
          { value: "allow", label: "Allow" },
        ],
      },
      { key: "url", label: "Web address" },
    ],
  },
  { key: "allow", label: "Never block", type: "list", placeholder: "example.com" },
];

const safeSearch: Field[] = [
  { key: "safeSearch.google", label: "Google without explicit results", type: "check" },
  { key: "safeSearch.bing", label: "Bing without explicit results", type: "check" },
  { key: "safeSearch.duckduckgo", label: "DuckDuckGo without explicit results", type: "check" },
  {
    key: "safeSearch.youtube",
    label: "YouTube",
    type: "choice",
    none: "No restriction",
    options: () => [
      { value: "moderate", label: "Moderate restriction" },
      { value: "strict", label: "Strict restriction" },
    ],
  },
];

const more: Field[] = [
  ...safeSearch,
  {
    key: "groups",
    label: "Groups of devices",
    type: "items",
    fresh: { name: "" },
    help: "Only the categories and lists of the group count for its devices",
    fields: [
      { key: "name", label: "Name" },
      { key: "networks", label: "Addresses and networks", net: { take: "network" }, type: "list" },
      { key: "categories", label: "Block categories", type: "list", only: true, options: () => Object.entries(kinds).map(([value, label]) => ({ value, label })) },
      { key: "lists", label: "Your own lists", type: "list" },
      { key: "allow", label: "Never block", type: "list" },
      ...safeSearch,
    ],
  },
];

const resolution: Field[] = [
  {
    key: "upstreams",
    label: "Servers that Nexora asks",
    type: "items",
    fresh: { protocol: "udp" },
    help: "Empty means the DNS servers of your network above. Names of your own devices always come from the firewall",
    fields: [
      { key: "name", label: "Name" },
      { key: "protocol", label: "How", type: "choice", options: choices("udp", "tcp", "dot", "doh") },
      { key: "address", label: "Address and port", placeholder: "9.9.9.9:53" },
      { key: "tlsName", label: "Name in its certificate, for dot" },
      { key: "url", label: "Web address, for doh" },
    ],
  },
  {
    key: "forwardZones",
    label: "Other servers for some domains",
    type: "items",
    fields: [
      { key: "domain", label: "Domain" },
      { key: "addresses", label: "Addresses and ports", type: "list", placeholder: "10.0.0.53:53" },
      { key: "validate", label: "Check signatures", type: "check" },
    ],
  },
  {
    key: "options",
    label: "Other settings of Nexora",
    type: "items",
    help: "Only those that differ from what the firewall uses",
    fields: [
      { key: "name", label: "Setting", placeholder: "resolver.cache_min_ttl" },
      { key: "value", label: "Value" },
    ],
  },
];

// The firewall has names of its own for this. Nexora can also answer differently for a group of
// devices, which only the command line offers.
const rewrites: Field[] = [
  {
    key: "rewrites",
    label: "Names that get another answer",
    type: "items",
    fresh: { type: "A", domain: "", value: "" },
    fields: [
      { key: "name", label: "Name of this entry" },
      { key: "domain", label: "Name to answer" },
      { key: "type", label: "Kind of answer", type: "choice", options: choices("A", "AAAA", "CNAME") },
      { key: "value", label: "Address or other name" },
      { key: "group", label: "Only for this group" },
    ],
  },
];

const servers: Field[] = [
  { key: "forwarders", label: "Ask these servers", type: "list", options: fixedObjects, placeholder: "9.9.9.9", help: "They answer the names that this firewall does not know" },
  {
    key: "encryptedForwarders",
    label: "Ask these servers, encrypted",
    type: "items",
    help: "DNS over TLS. The provider cannot see or change the questions. The servers above are then only used to find the time servers",
    fields: [
      { key: "name", label: "Name", placeholder: "dns.quad9.net" },
      { key: "addresses", label: "Addresses", type: "list", options: fixedObjects, placeholder: "9.9.9.9" },
    ],
  },
  {
    key: "domains",
    label: "Other servers for some domains",
    type: "items",
    help: "Such as the domain of an office behind a VPN",
    fields: [
      { key: "name", label: "Domain", placeholder: "corp.example" },
      { key: "servers", label: "Servers", net: {}, type: "list", options: fixedObjects, placeholder: "10.0.0.53" },
    ],
  },
];

const ownNames: Field[] = [
  { key: "domain", label: "Local domain", placeholder: "home.arpa", help: "Devices are found as nas and as nas.home.arpa" },
  {
    key: "hosts",
    label: "Own names",
    type: "items",
    help: "*.example.com stands for every name below example.com. Devices that got their address from this firewall are known by their name already",
    fields: [
      { key: "name", label: "Name", placeholder: "nas" },
      { key: "address", label: "Address", net: {}, options: fixedObjects },
      { key: "ipv6", label: "IPv6 address as well", net: { only: "ipv6" }, options: fixedObjects },
    ],
  },
];

const itself: Field[] = [
  { key: "dnsServers", label: "Ask other servers", type: "list", options: fixedObjects, placeholder: "Same as your network", help: "Asked without encryption. Local names and domains with servers of their own are still found. If these servers do not answer, the firewall asks like your network" },
];

// The screens of Nexora whose changes the configuration can hold. Its users, API tokens and engines
// are the work of the firewall itself.
const screens = "dashboard,query-log,resolution,filtering,filter-categories,policies,rpz,rewrites,dnssec,zones,catalog-zones,access-control,settings,audit,help";

/** One stop of a question on its way. */
function Stop({ name, skipped, children }: { name: string; skipped?: boolean; children: ReactNode }) {
  return (
    <li className={`flex min-w-0 items-center gap-3 max-md:flex-col max-md:items-stretch md:flex-1`}>
      <ArrowRight size={16} aria-hidden className="shrink-0 text-soft max-md:mx-auto max-md:rotate-90" />
      <div className={`min-w-0 flex-1 rounded-lg border px-3 py-2 ${skipped ? "border-dashed border-line text-soft" : "border-line-strong bg-raised"}`}>
        <p className="text-sm font-medium">{name}</p>
        <p className="text-xs break-words text-soft">{children}</p>
      </div>
    </li>
  );
}

function Way({ from, children }: { from: string; children: ReactNode }) {
  return (
    <div className="flex gap-3 max-md:flex-col md:items-center">
      <p className="shrink-0 text-sm font-semibold md:w-36">{from}</p>
      <ol aria-label={`Way of a question from: ${from}`} className="flex min-w-0 flex-1 gap-3 max-md:flex-col">
        {children}
      </ol>
    </div>
  );
}

/** Who answers a question, for the devices and for the firewall. It follows the draft. */
function Path({ config }: { config: Config }) {
  const { dns } = config;
  const encrypted = (dns.encryptedForwarders ?? []).map((f) => f.name);
  const outside = encrypted.length ? `${encrypted.join(", ")}, encrypted` : dns.forwarders.join(", ") || "none set";
  const own = config.system.dnsServers ?? [];
  const names = "Knows your own names and devices";
  const filter = config.dnsFilter?.enabled ? config.dnsFilter : undefined;
  const recursive = filter?.options?.some((o) => o.name === "resolution.mode" && o.value === "recursive");
  const chosen = (filter?.upstreams ?? []).filter((u) => !u.disabled && u.address !== "127.0.0.1:53");
  const apart = recursive || (filter?.upstreams?.length && !filter.upstreams.some((u) => !u.disabled && u.address === "127.0.0.1:53"));
  return (
    <Panel title="How a name is looked up" className="mb-8">
      <div className="space-y-5 p-5">
        <Way from="Your network">
          <Stop name="Nexora" skipped={!config.dnsFilter?.enabled}>
            {config.dnsFilter?.enabled ? "Blocks what you chose" : "Off, so skipped"}
          </Stop>
          <Stop name="DNS server of the firewall">{apart ? "Asked by Nexora only for your own names and devices" : names}</Stop>
          <Stop name="Servers on the internet">{recursive ? "Nexora asks the servers of each domain itself" : apart ? `Set in Nexora: ${chosen.map((u) => u.name).join(", ") || "none"}` : outside}</Stop>
        </Way>
        {scope.kind !== "shared" && (
          <Way from="The firewall itself">
            <Stop name="Nexora" skipped>
              Never used
            </Stop>
            <Stop name="DNS server of the firewall">{names}</Stop>
            <Stop name="Servers on the internet">{own.length ? own.join(", ") : `The same: ${outside}`}</Stop>
          </Way>
        )}
      </div>
    </Panel>
  );
}

function Group({ title, about, children }: { title: string; about: string; children: ReactNode }) {
  return (
    <section aria-label={title} className="mb-10">
      <h2 className="text-lg font-semibold">{title}</h2>
      <p className="mt-1 mb-4 max-w-2xl text-sm text-soft">{about}</p>
      <div className="space-y-6">{children}</div>
    </section>
  );
}

export function Dns() {
  const draft = useDraft();
  const cache = useQueryClient();
  const version = useStatus().data?.version.version;
  const live = useQuery({ queryKey: ["dns-filter"], queryFn: () => take(client.GET("/status/dns-filter")), refetchInterval: 3000, enabled: scope.kind !== "shared" });
  try {
    localStorage.setItem("nexora-screens", screens);
  } catch {
    // It shows all its screens then.
  }
  // A change in the screens is a new version of the configuration.
  useEffect(() => {
    void cache.invalidateQueries({ queryKey: ["draft"] });
    void cache.invalidateQueries({ queryKey: ["history"] });
  }, [cache, version]);
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const s = live.data;
  const { config } = draft.data;
  const on = Boolean(config.dnsFilter?.enabled);
  const asking = config.zones.filter((z) => z.access?.includes("dns")).map((z) => z.name);
  const chosen = Boolean(config.dnsFilter?.categories?.length || config.dnsFilter?.lists?.length);
  return (
    <>
      <PageHead title="DNS" about="Turns names such as example.com into addresses, for the devices on your network and for the firewall itself.">
        {scope.kind !== "shared" && s && <Tag tone={s.filtering ? "good" : s.enabled ? "warn" : "plain"}>{s.filtering ? "Nexora is filtering" : s.enabled ? "Nexora is not filtering" : "Nexora is off"}</Tag>}
        {scope.kind === "own" && s?.enabled && <Button onClick={() => document.getElementById("nexora")?.scrollIntoView({ behavior: "smooth" })}>All settings of Nexora</Button>}
      </PageHead>
      <div className="mb-4 space-y-2 empty:hidden">
        {live.error && <Notice tone="bad">{live.error.message}</Notice>}
        {s?.error && <Notice tone="bad">{s.error}</Notice>}
        {s?.enabled && !s.filtering && !s.error && <Notice tone="warn">The filter is starting. Until then, devices get answers without it.</Notice>}
      </div>
      <Path config={config} />
      <Group title="For the devices on your network" about="For every device in a zone with dns access. The firewall uses the servers here too, unless you give it its own below.">
      <Feature
        title="Nexora: block advertising, malware and other names"
        part="dnsFilter"
        value={on ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: "Every name is answered. Nexora does not run and uses no memory." },
          { value: "on", label: "On", about: "Nexora starts and checks each name before the firewall answers. It blocks what you choose, and nothing until then." },
        ]}
        modules={["platform", "dns-filter"]}
        onChange={(c, v) => turn(c, "dnsFilter", v === "on")}
      >
        {!on ? (
          <p className="text-sm text-soft">
            Turn it on and commit. After one to two minutes the screens of Nexora appear on this page, for categories, lists, groups of devices and the questions they ask. It takes about 120 MB of memory, and Kubernetes 700 MB for all modules together.
          </p>
        ) : asking.length === 0 && scope.kind !== "shared" ? (
          <Notice tone="warn">
            No zone may ask this firewall for names, so nothing is filtered. Give a <Link to="/zones">zone</Link> dns access.
          </Notice>
        ) : (
          <>
            {!chosen && <Notice tone="warn">Nothing is blocked yet. {scope.kind !== "own" ? "Choose categories below." : s?.screens ? "Choose categories in the screens of Nexora below." : "The screens of Nexora appear below when it runs. Choose categories there."}</Notice>}
            {asking.length > 0 && <p className="text-sm text-soft">Filters for the zones {asking.join(", ")}, which may ask this firewall for names.</p>}
          </>
        )}
      </Feature>
        <Section part={{ key: "dns", title: "DNS servers", fields: servers }} config={config} />
        <Section part={{ key: "dns", title: "Names on your network", fields: ownNames }} config={config} />
      </Group>
      {scope.kind !== "shared" && (
        <Group title="Only for the firewall itself" about="For what the firewall looks up for its own work, such as updates, lists and time servers. Devices never use this.">
          <Section part={{ key: "system", title: "DNS servers of the firewall itself", fields: itself }} config={config} />
        </Group>
      )}
      {(on || scope.kind !== "own") && (
        <Group title="Nexora" about="What it blocks and for whom, where it looks names up, and the questions of each device.">
          <Section part={{ key: "dnsFilter", title: "Options of Nexora", fields: settings }} config={config} />
          <Section
            part={{ key: "dnsFilter", title: "Suspicious questions", about: "Finds devices that hide data in DNS, and malware that tries many random names. No list knows these.", fields: suspicious }}
            config={config}
          />
          {scope.kind === "own" && s?.enabled && <Finds />}
          <NewDomains config={config} />
          {scope.kind !== "own" && <Section part={{ key: "dnsFilter", title: "Lists and categories", fields: [...rules, ...more, ...resolution] }} config={config} look="plain" />}
          {scope.kind !== "own" && Boolean(config.dnsFilter?.rewrites?.length) && (
            <Section part={{ key: "dnsFilter", title: "Answers set in Nexora", about: "These only work while Nexora runs. Names that are the same for all devices belong under Names on your network.", fields: rewrites }} config={config} look="plain" />
          )}
          {scope.kind === "own" && s?.enabled && (
            <div id="nexora" className="scroll-mt-16">
              <Panel title="All settings of Nexora">
                <p className="border-b border-line px-5 py-3 text-sm text-soft">A change here works at once, without a commit, and is saved as its own version. Names of your own devices keep working, whatever servers you choose here.</p>
                {s.screens ? (
                  <iframe src="/dns-filter/" title="All settings of Nexora" className="block h-[max(40rem,calc(100dvh-12rem))] w-full" />
                ) : (
                  <p className="px-5 py-12 text-center text-sm text-soft">Loading…</p>
                )}
              </Panel>
            </div>
          )}
        </Group>
      )}
    </>
  );
}
