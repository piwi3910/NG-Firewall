import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight } from "lucide-react";
import { type ReactNode, useEffect } from "react";
import { Link } from "react-router";
import { client, type Config, take, useDraft, useStatus } from "../api";
import { Feature, turn } from "../feature";
import { choices, type Field } from "../form";
import { fixedObjects } from "../objects";
import { scope } from "../scope";
import { Notice, PageHead, Panel, Tag } from "../ui";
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
      { key: "networks", label: "Addresses and networks", type: "list" },
      { key: "categories", label: "Block categories", type: "list", only: true, options: () => Object.entries(kinds).map(([value, label]) => ({ value, label })) },
      { key: "lists", label: "Your own lists", type: "list" },
      { key: "allow", label: "Never block", type: "list" },
      ...safeSearch,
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
      { key: "servers", label: "Servers", type: "list", options: fixedObjects, placeholder: "10.0.0.53" },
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
      { key: "address", label: "Address", options: fixedObjects },
      { key: "ipv6", label: "IPv6 address as well", options: fixedObjects },
    ],
  },
];

const itself: Field[] = [
  { key: "dnsServers", label: "Ask other servers", type: "list", options: fixedObjects, placeholder: "Same as your network", help: "Asked without encryption. Local names and domains with servers of their own are still found. If these servers do not answer, the firewall asks like your network" },
];

// The screens of Nexora that make sense here. The rest is set by the firewall.
const screens = "dashboard,query-log,filtering,filter-categories,policies";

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
  return (
    <Panel title="How a name is looked up" className="mb-8">
      <div className="space-y-5 p-5">
        <Way from="Your network">
          <Stop name="Nexora" skipped={!config.dnsFilter?.enabled}>
            {config.dnsFilter?.enabled ? "Blocks what you chose" : "Off, so skipped"}
          </Stop>
          <Stop name="DNS server of the firewall">{names}</Stop>
          <Stop name="Servers on the internet">{outside}</Stop>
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
        <Group title="Nexora" about="What it blocks, for whom, and the questions of each device.">
          <Section part={{ key: "dnsFilter", title: "Options of Nexora", fields: settings }} config={config} />
          {scope.kind !== "own" && <Section part={{ key: "dnsFilter", title: "Lists and categories", fields: [...rules, ...more] }} config={config} look="plain" />}
          {Boolean(config.dnsFilter?.rewrites?.length) && (
            <Section part={{ key: "dnsFilter", title: "Answers set in Nexora", about: "These only work while Nexora runs. Names that are the same for all devices belong under Names on your network.", fields: rewrites }} config={config} look="plain" />
          )}
          {scope.kind === "own" && s?.enabled && (
            <Panel title="Lists, categories and questions">
              <p className="border-b border-line px-5 py-3 text-sm text-soft">A change here works at once, without a commit, and is saved as its own version.</p>
              {s.screens ? (
                <iframe src="/dns-filter/" title="Lists, categories and questions" className="block h-[max(40rem,calc(100dvh-12rem))] w-full" />
              ) : (
                <p className="px-5 py-12 text-center text-sm text-soft">Loading…</p>
              )}
            </Panel>
          )}
        </Group>
      )}
    </>
  );
}
