import { ArrowRight, Pencil } from "lucide-react";
import { type ReactNode, useContext, useState } from "react";
import { Link } from "react-router";
import { type Config, useDraft, useEdit, useRights } from "../api";
import { CollectionPage, Words } from "../collection";
import { Editor, type Field, flatten, type Item } from "../form";
import { Making, making } from "../making";
import { fixedObjects } from "../objects";
import { live as onFirewall, scope } from "../scope";
import { Button, PageHead, Panel } from "../ui";
import { FilterNotice } from "./dnsfilter";
import { disabledField, offField } from "./collections";
import { Section } from "./system";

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
      offField,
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
      offField,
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
      offField,
    ],
  },
];

const itself: Field[] = [
  { key: "dnsServers", label: "Ask other servers", type: "list", options: fixedObjects, placeholder: "Same as your network", help: "Asked without encryption. Local names and domains with servers of their own are still found. If these servers do not answer, the firewall asks like your network" },
];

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
  const encrypted = (dns.encryptedForwarders ?? []).filter((f) => !f.disabled).map((f) => f.name);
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
          <Stop name="DNS filter" skipped={!config.dnsFilter?.enabled}>
            {config.dnsFilter?.enabled ? "Blocks what you chose" : "Off, so skipped"}
          </Stop>
          <Stop name="DNS server of the firewall">{apart ? "Asked by the filter only for your own names and devices" : names}</Stop>
          <Stop name="Servers on the internet">{recursive ? "The filter asks the servers of each domain itself" : apart ? `Only for the filter: ${chosen.map((u) => u.name).join(", ") || "none"}` : outside}</Stop>
        </Way>
        {scope.kind !== "shared" && (
          <Way from="The firewall itself">
            <Stop name="DNS filter" skipped>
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


// ---- how the filter itself looks names up ----

const upstreamFields: Field[] = [
  { key: "name", label: "Name", placeholder: "quad9" },
  {
    key: "protocol",
    label: "How to ask it",
    type: "choice",
    options: () => [
      { value: "udp", label: "Without encryption" },
      { value: "tcp", label: "Without encryption, over TCP" },
      { value: "dot", label: "DNS over TLS" },
      { value: "doh", label: "DNS over HTTPS" },
    ],
  },
  { key: "address", label: "Address and port", placeholder: "9.9.9.9:53", help: "DNS over TLS usually has port 853", show: (i) => i.protocol !== "doh" },
  { key: "tlsName", label: "Name in its certificate", placeholder: "dns.quad9.net", show: (i) => i.protocol === "dot" },
  { key: "url", label: "Web address", placeholder: "https://dns.quad9.net/dns-query", show: (i) => i.protocol === "doh" },
  { key: "timeout", label: "Milliseconds to wait", type: "number", placeholder: "2000", more: true },
  { key: "ca", label: "Its certificate authority", type: "file", help: "In PEM format. Only for a server of your own", more: true, show: (i) => i.protocol === "dot" || i.protocol === "doh" },
  { key: "disabled", label: "Turn off without deleting", type: "check" },
];
const ways: Record<string, string> = { udp: "without encryption", tcp: "without encryption, over TCP", dot: "DNS over TLS", doh: "DNS over HTTPS" };

const groups = making((c) => (c.dnsFilter?.groups ?? []).map((g) => ({ value: g.name })), "dnsFilter.groups");

const Upstreams = () => (
  <CollectionPage
    part
    name="dnsFilter.upstreams"
    title="Servers that only the filter asks"
    about="The filter usually asks the DNS servers of your network above. With servers here, it asks these instead, in this order. Your own names and devices are still found."
    noun="server"
    ordered
    empty="None, so the filter asks the DNS servers of your network."
    fresh={() => ({ name: "", protocol: "udp" })}
    columns={[
      { head: "Name", cell: (i) => <span className="flex items-center gap-2 font-medium">{String(i.name)}</span> },
      { head: "Address", cell: (i) => <span className="font-mono break-all">{String((i.protocol === "doh" ? i.url : i.address) ?? "")}</span> },
      { head: "How", cell: (i) => ways[String(i.protocol)] },
    ]}
    fields={upstreamFields}
  />
);

const ForwardZones = () => (
  <CollectionPage
    part
    name="dnsFilter.forwardZones"
    keyField="domain"
    title="Domains that the filter asks others about"
    about="Like the other servers for some domains above, and only for devices on your network. Here the filter can also check signatures."
    noun="domain"
    empty="None."
    fresh={() => ({ domain: "", addresses: [] })}
    columns={[
      { head: "Domain", cell: (i) => <span className="font-medium">{String(i.domain)}</span> },
      { head: "Servers", cell: (i) => <Words of={i.addresses} /> },
      { head: "Signatures", cell: (i) => (i.validate ? "checked" : <span className="text-soft">not checked</span>) },
    ]}
    fields={[
      { key: "domain", label: "Domain", placeholder: "corp.example" },
      { key: "addresses", label: "Addresses and ports of its servers", type: "list", placeholder: "10.0.0.53:53" },
      { key: "validate", label: "Check the signatures of its answers (DNSSEC)", type: "check" },
      disabledField,
    ]}
  />
);

const Rewrites = () => (
  <CollectionPage
    part
    name="dnsFilter.rewrites"
    title="Other answers for some names"
    about="For one device group, or to lead a name to another one. They only work while the filter runs. A name that is the same for everybody belongs to Own names above."
    noun="answer"
    empty="None."
    fresh={() => ({ name: "", type: "A", domain: "", value: "" })}
    columns={[
      { head: "Entry", cell: (i) => <span className="font-medium">{String(i.name)}</span> },
      { head: "Name", cell: (i) => <span className="font-mono break-all">{String(i.domain)}</span> },
      { head: "Answer", cell: (i) => <><span className="font-mono break-all">{String(i.value)}</span> <span className="text-xs text-soft">{String(i.type)}</span></> },
      { head: "For", cell: (i) => (i.group ? String(i.group) : <span className="text-soft">everyone</span>) },
    ]}
    fields={[
      { key: "name", label: "Name of this entry", placeholder: "nas-for-guests", help: "Without spaces" },
      { key: "domain", label: "Name to answer", placeholder: "nas.example.com", help: "*.example.com stands for every name below it" },
      { key: "type", label: "Kind of answer", type: "choice", options: () => [{ value: "A", label: "IPv4 address" }, { value: "AAAA", label: "IPv6 address" }, { value: "CNAME", label: "Another name" }] },
      { key: "value", label: "Answer", placeholder: "192.168.1.10" },
      { key: "group", label: "Only for", type: "choice", none: "Everyone", options: groups },
      { key: "ttl", label: "Seconds that devices may remember it", type: "number", placeholder: "300" },
      disabledField,
    ]}
  />
);

/** A setting of Nexora, with what the firewall uses when nothing else is chosen. */
type Option = Field & { usual: string; /** The input shows the value divided by this. */ unit?: number };
const validates = (i: Item) => Boolean(i["dnssec.validation"]);
const recurses = (i: Item) => i["resolution.mode"] === "recursive";
const options: Option[] = [
  { key: "resolution.mode", usual: "forward", label: "Where it looks names up", type: "choice", options: () => [{ value: "forward", label: "It asks the servers above" }, { value: "recursive", label: "By itself, at the servers of each domain" }], help: "By itself, no provider sees all questions, and the first answer takes longer" },
  { key: "resolver.strategy", usual: "ordered", label: "With several servers", type: "choice", options: () => [{ value: "ordered", label: "The first that works" }, { value: "fastest", label: "The fastest" }, { value: "parallel", label: "All at once, the first answer counts" }], show: (i) => !recurses(i) },
  { key: "resolver.parallel_max", usual: "0", label: "Most servers at once", type: "number", help: "0 means all", show: (i) => !recurses(i) && i["resolver.strategy"] === "parallel" },
  { key: "dnssec.validation", usual: "false", label: "Check signatures (DNSSEC)", type: "check", help: "Refuses forged answers. Names inside your network are usually not signed" },
  { key: "dnssec.validate_forwarded", usual: "false", label: "Also check answers of other servers", type: "check", show: validates },
  { key: "dnssec.rfc5011", usual: "false", label: "Take over new trust anchors by itself", type: "check", show: validates },
  { key: "resolver.rebind_protection", usual: "false", label: "Refuse outside names with inside addresses", type: "check", help: "The firewall does this already for its own servers. Turn it on for servers that only the filter asks" },
  { key: "resolver.rebind_allow_domains", usual: "", label: "Domains that may have inside addresses", type: "list", placeholder: "corp.example", show: (i) => Boolean(i["resolver.rebind_protection"]) },
  { key: "access_control.allow_cidrs", usual: "0.0.0.0/0 ::/0", label: "Networks that may ask about anything", net: { take: "network" }, type: "list", placeholder: "192.168.0.0/16", help: "Besides the zones with dns access. Limit this before the zone to the internet gets that access" },
  { key: "access_control.authoritative_allow_cidrs", usual: "0.0.0.0/0 ::/0", label: "Networks that may ask about your DNS zones", net: { take: "network" }, type: "list", placeholder: "0.0.0.0/0" },
  { key: "resolver.cache_max_bytes", usual: String(32 << 20), unit: 1 << 20, label: "Memory for answers, in MB", type: "number", more: true },
  { key: "resolver.cache_min_ttl", usual: "0", label: "Remember an answer at least, in seconds", type: "number", more: true },
  { key: "resolver.cache_max_ttl", usual: "86400", label: "Remember an answer at most, in seconds", type: "number", more: true },
  { key: "resolver.cache_negative_max_ttl", usual: "3600", label: "Remember that a name does not exist, in seconds", type: "number", more: true },
  { key: "resolver.cache_stale_window", usual: "3600", label: "Use old answers when no server replies, in seconds", type: "number", more: true },
  { key: "resolver.block_ttl", usual: "60", label: "Devices remember a blocked name, in seconds", type: "number", more: true },
  { key: "resolution.qname_minimisation", usual: "true", label: "Tell each server only the part of the name it needs", type: "check", more: true, show: recurses },
  { key: "resolution.aggressive_nsec", usual: "false", label: "Learn from signatures which names do not exist", type: "check", more: true, show: (i) => recurses(i) && validates(i) },
  { key: "resolution.max_upstream_queries", usual: "100", label: "Most questions to others for one answer", type: "number", more: true, show: recurses },
  { key: "resolution.max_delegation_depth", usual: "32", label: "Most steps from one server to the next", type: "number", more: true, show: recurses },
  { key: "resolution.authority_port", usual: "53", label: "Port of the servers of domains", type: "number", more: true, show: recurses },
  { key: "resolution.recursor_cache_max_bytes", usual: String(64 << 20), unit: 1 << 20, label: "Memory for the servers of domains, in MB", type: "number", more: true, show: recurses },
  { key: "resolution.root_hints", usual: "[]", label: "Other root servers, as JSON", more: true, show: recurses },
  { key: "resolver.otlp_endpoint", usual: "", label: "Send traces to this OpenTelemetry address", placeholder: "http://192.168.1.20:4317", more: true },
  { key: "resolver.trace_sample_one_in", usual: "0", label: "Trace one of so many questions", type: "number", help: "0 means none", more: true },
  { key: "resolver.trace_slow_threshold_us", usual: "100000", unit: 1000, label: "Always trace answers slower than, in milliseconds", type: "number", more: true },
];

const shownValue = (o: Option, v: string): unknown => (o.type === "check" ? v === "true" : o.type === "number" ? Number(v) / (o.unit ?? 1) : o.type === "list" ? v.split(/\s+/).filter(Boolean) : v);
const storedValue = (o: Option, v: unknown) => (o.type === "check" ? String(v === true) : o.type === "number" ? String(Math.round(Number(v) * (o.unit ?? 1))) : o.type === "list" ? ((v as string[] | undefined) ?? []).join(" ") : String(v ?? ""));
const empty = (v: unknown) => v === undefined || v === "" || (Array.isArray(v) && !v.length);

/** What differs from the usual, in words, and a dialog with all of it. */
function Options({ config }: { config: Config }) {
  const edit = useEdit();
  const { operate } = useRights();
  const { data } = useDraft();
  const [open, setOpen] = useState(false);
  const set = config.dnsFilter?.options ?? [];
  const valueOf = (o: Option) => set.find((s) => s.name === o.key)?.value ?? o.usual;
  const nested: Item = {};
  for (const o of options) {
    const [section, name] = o.key.split(".") as [string, string];
    nested[section] = { ...(nested[section] as Item | undefined), [name]: shownValue(o, valueOf(o)) };
  }
  const words = (o: Option, value: string) => {
    const v = shownValue(o, value);
    if (typeof v === "boolean") return v ? "on" : "off";
    return o.options?.(config, {}, {}).find((x) => x.value === v)?.label ?? (Array.isArray(v) ? v.join(", ") || "none" : String(v) || "none");
  };
  return (
    <Panel part="dnsFilter">
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5" data-field="options">
        <div className="min-w-0">
          <h2 className="font-semibold">How the filter works</h2>
          <p className="text-sm text-soft">Signatures (DNSSEC), looking names up without a provider, who may ask, and what it remembers.</p>
        </div>
        <Button disabled={!operate} onClick={() => setOpen(true)}>
          <Pencil size={15} /> Change
        </Button>
      </div>
      <dl className="grid gap-x-8 gap-y-3 border-t border-line px-5 py-4 text-sm sm:grid-cols-2 xl:grid-cols-3">
        {set.length === 0 && <p className="col-span-full text-soft">Everything is as the firewall usually has it: it asks the servers of your network, and does not check signatures.</p>}
        {set.map((s) => {
          const o = options.find((x) => x.key === s.name);
          return (
            <div key={s.name} className="min-w-0">
              <dt className="text-xs text-soft">{o?.label ?? s.name}</dt>
              <dd className="break-words">{o ? words(o, s.value) : s.value}</dd>
              {data?.problems.filter((p) => p.path[1] === "options" && p.path[2] === s.name).map((p) => <dd key={p.message} className="text-xs text-bad">{p.message}</dd>)}
            </div>
          );
        })}
      </dl>
      {open && (
        <Editor
          title="How the filter works"
          fields={options.map((o) => ({ ...o, path: [o.key] }))}
          initial={nested}
          config={config}
          problems={data?.problems}
          path={["dnsFilter", "options"]}
          onClose={() => setOpen(false)}
          onSave={(item) => {
            const flat = flatten(item, options);
            return edit.mutateAsync((c) => {
              const d = (c.dnsFilter ??= {} as NonNullable<Config["dnsFilter"]>);
              const old = d.options ?? [];
              const next = old.filter((x) => !options.some((o) => o.key === x.name));
              for (const o of options) {
                const was = old.find((x) => x.name === o.key)?.value ?? o.usual;
                // An input that is hidden or empty goes back to the usual.
                const v = flat[o.key];
                const value = v === undefined && o.type === "check" && (o.show?.(flat) ?? true) ? "false" : empty(v) ? o.usual : JSON.stringify(v) === JSON.stringify(shownValue(o, was)) ? was : storedValue(o, v);
                if (value !== o.usual) next.push({ name: o.key, value });
              }
              d.options = next.length ? next : undefined;
            });
          }}
        />
      )}
    </Panel>
  );
}

export function Dns() {
  const draft = useDraft();
  const asked = useContext(Making);
  if (asked?.kind)
    return (
      <>
        <Upstreams />
        <ForwardZones />
        <Rewrites />
      </>
    );
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const filter = config.dnsFilter;
  // Without the filter these do nothing, so they only show when something is there.
  const shown = filter?.enabled || scope.kind === "shared" || filter?.upstreams?.length || filter?.forwardZones?.length || filter?.rewrites?.length || filter?.options?.length;
  return (
    <>
      <PageHead title="DNS servers" about="Turns names such as example.com into addresses, for the devices on your network and for the firewall itself." />
      <div className="mb-4 space-y-2 empty:hidden">
        <FilterNotice />
      </div>
      <Path config={config} />
      <Group title="For the devices on your network" about="For every device in a zone with dns access. The firewall uses the servers here too, unless you give it its own below.">
        <Section part={{ key: "dns", title: "DNS servers", fields: servers }} config={config} />
        <Section part={{ key: "dns", title: "Own names", fields: ownNames }} config={config} look="plain" />
      </Group>
      {onFirewall && (
        <Group title="Only for the firewall itself" about="For what the firewall looks up for its own work, such as updates, lists and time servers. Devices never use this.">
          <Section part={{ key: "system", title: "DNS servers of the firewall itself", fields: itself }} config={config} look="plain" />
        </Group>
      )}
      {shown ? (
        <Group title="For the DNS filter" about="The filter stands in front of the servers above and needs none of this. It is for networks with more wishes.">
          <Options config={config} />
          <Upstreams />
          <ForwardZones />
          <Rewrites />
        </Group>
      ) : (
        <p className="text-sm text-soft">
          Checking signatures (DNSSEC), looking names up without a provider and different answers for some devices come with <Link to="/dns-filtering">DNS filtering</Link>.
        </p>
      )}
    </>
  );
}
