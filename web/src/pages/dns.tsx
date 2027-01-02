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
import { type About, Help } from "../help";
import { texts } from "../texts/dns";

const servers: Field[] = [
  { key: "forwarders", label: "Upstream servers", type: "list", options: fixedObjects, placeholder: "9.9.9.9", help: texts.forwarders },
  {
    key: "encryptedForwarders",
    label: "Upstream servers (DoT/DoH)",
    type: "items",
    of: "dns.encryptedForwarders",
    help: texts.encryptedForwarders,
    fields: [
      { key: "name", label: "Name", help: texts.name, placeholder: "dns.quad9.net" },
      { key: "addresses", label: "Addresses", help: texts.addresses, type: "list", options: fixedObjects, placeholder: "9.9.9.9" },
      offField,
    ],
  },
  {
    key: "domains",
    label: "Conditional forwarding",
    type: "items",
    help: texts.domains,
    fields: [
      { key: "name", label: "Domain", help: texts.name2, placeholder: "corp.example" },
      { key: "servers", label: "Servers", help: texts.servers, net: {}, type: "list", options: fixedObjects, placeholder: "10.0.0.53" },
      offField,
    ],
  },
];

const ownNames: Field[] = [
  { key: "domain", label: "Local domain (search domain)", placeholder: "home.arpa", help: texts.domain },
  {
    key: "hosts",
    label: "Local DNS records",
    type: "items",
    of: "dns.hosts",
    help: texts.hosts,
    fields: [
      { key: "name", label: "Name", help: texts.name3, placeholder: "nas" },
      { key: "address", label: "Address", help: texts.address, net: {}, options: fixedObjects },
      { key: "ipv6", label: "AAAA address", help: texts.ipv6, net: { only: "ipv6" }, options: fixedObjects },
      offField,
    ],
  },
];

const itself: Field[] = [
  { key: "dnsServers", label: "Upstream servers", type: "list", options: fixedObjects, placeholder: "Same as your network", help: texts.dnsServers2 },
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
  const outside = encrypted.length ? `${encrypted.join(", ")}, encrypted` : dns.forwarders.join(", ") || "none configured";
  const own = config.system.dnsServers ?? [];
  const names = "Knows your own names and devices";
  const filter = config.dnsFilter?.enabled ? config.dnsFilter : undefined;
  const recursive = filter?.options?.some((o) => o.name === "resolution.mode" && o.value === "recursive");
  const chosen = (filter?.upstreams ?? []).filter((u) => !u.disabled && u.address !== "127.0.0.1:53");
  const apart = recursive || (filter?.upstreams?.length && !filter.upstreams.some((u) => !u.disabled && u.address === "127.0.0.1:53"));
  return (
    <Panel title="Resolution path" className="mb-4">
      <div className="space-y-4 p-4">
        <Way from="Your network">
          <Stop name="DNS filter" skipped={!config.dnsFilter?.enabled}>
            {config.dnsFilter?.enabled ? "DNS filter" : "Disabled, bypassed"}
          </Stop>
          <Stop name="DNS server of the firewall">{apart ? "Asked by the filter only for your own names and devices" : names}</Stop>
          <Stop name="Servers on the internet">{recursive ? "The filter asks the servers of each domain itself" : apart ? `Only for the filter: ${chosen.map((u) => u.name).join(", ") || "none"}` : outside}</Stop>
        </Way>
        {scope.kind !== "shared" && (
          <Way from="The firewall itself">
            <Stop name="DNS filter" skipped>
              Unused
            </Stop>
            <Stop name="DNS server of the firewall">{names}</Stop>
            <Stop name="Servers on the internet">{own.length ? own.join(", ") : `The same: ${outside}`}</Stop>
          </Way>
        )}
      </div>
    </Panel>
  );
}

function Group({ title, about, children }: { title: string; about: About; children: ReactNode }) {
  return (
    <section aria-label={title} className="mb-4">
      <h2 className="mb-3 flex items-center gap-2 text-lg font-semibold">
        {title} <Help title={title} about={about} />
      </h2>
      <div className="space-y-4">{children}</div>
    </section>
  );
}


// ---- how the filter itself looks names up ----

const upstreamFields: Field[] = [
  { key: "name", label: "Name", help: texts.name4, placeholder: "quad9" },
  {
    key: "protocol",
    label: "Protocol", help: texts.protocol,
    type: "choice",
    options: () => [
      { value: "udp", label: "Plain DNS (UDP)" },
      { value: "tcp", label: "Plain DNS (TCP)" },
      { value: "dot", label: "DNS over TLS (DoT)" },
      { value: "doh", label: "DNS over HTTPS (DoH)" },
    ],
  },
  { key: "address", label: "Address and port", placeholder: "9.9.9.9:53", help: texts.address2, show: (i) => i.protocol !== "doh" },
  { key: "tlsName", label: "TLS server name", help: texts.tlsName, placeholder: "dns.quad9.net", show: (i) => i.protocol === "dot" },
  { key: "url", label: "URL", help: texts.url, placeholder: "https://dns.quad9.net/dns-query", show: (i) => i.protocol === "doh" },
  { key: "timeout", label: "Timeout (ms)", help: texts.timeout, type: "number", placeholder: "2000", more: true },
  { key: "ca", label: "CA certificate", type: "file", help: texts.ca, more: true, show: (i) => i.protocol === "dot" || i.protocol === "doh" },
  { key: "disabled", label: "Disabled", type: "check" },
];
const ways: Record<string, string> = { udp: "plain DNS", tcp: "plain DNS over TCP", dot: "DNS over TLS (DoT)", doh: "DNS over HTTPS (DoH)" };

const groups = making((c) => (c.dnsFilter?.groups ?? []).map((g) => ({ value: g.name })), "dnsFilter.groups");

const Upstreams = () => (
  <CollectionPage
    part
    name="dnsFilter.upstreams"
    title="Upstream resolvers of the DNS filter"
    about={texts.upstreamResolversOfTheDns}
    noun="upstream server"
    ordered
    empty="No upstream servers. The filter uses the DNS servers of the network."
    fresh={() => ({ name: "", protocol: "udp" })}
    columns={[
      { head: "Name", cell: (i) => <span className="flex items-center gap-2 font-medium">{String(i.name)}</span> },
      { head: "Address", cell: (i) => <span className="font-mono break-all">{String((i.protocol === "doh" ? i.url : i.address) ?? "")}</span> },
      { head: "Protocol", cell: (i) => ways[String(i.protocol)] },
    ]}
    fields={upstreamFields}
  />
);

const ForwardZones = () => (
  <CollectionPage
    part
    name="dnsFilter.forwardZones"
    keyField="domain"
    title="Forward zones of the DNS filter"
    about={texts.forwardZonesOfTheDns}
    noun="forward zone"
    empty="None."
    fresh={() => ({ domain: "", addresses: [] })}
    columns={[
      { head: "Domain", cell: (i) => <span className="font-medium">{String(i.domain)}</span> },
      { head: "Servers", cell: (i) => <Words of={i.addresses} /> },
      { head: "DNSSEC", cell: (i) => (i.validate ? "checked" : <span className="text-soft">not validated</span>) },
    ]}
    fields={[
      { key: "domain", label: "Domain", help: texts.domain2, placeholder: "corp.example" },
      { key: "addresses", label: "Server addresses and ports", help: texts.addresses2, type: "list", placeholder: "10.0.0.53:53" },
      { key: "validate", label: "DNSSEC validation", help: texts.validate, type: "check" },
      disabledField,
    ]}
  />
);

const Rewrites = () => (
  <CollectionPage
    part
    name="dnsFilter.rewrites"
    title="DNS rewrites"
    about={texts.dnsRewrites}
    noun="DNS rewrite"
    empty="None."
    fresh={() => ({ name: "", type: "A", domain: "", value: "" })}
    columns={[
      { head: "Entry", cell: (i) => <span className="font-medium">{String(i.name)}</span> },
      { head: "Name", cell: (i) => <span className="font-mono break-all">{String(i.domain)}</span> },
      { head: "Answer", cell: (i) => <><span className="font-mono break-all">{String(i.value)}</span> <span className="text-xs text-soft">{String(i.type)}</span></> },
      { head: "Clients", cell: (i) => (i.group ? String(i.group) : <span className="text-soft">all clients</span>) },
    ]}
    fields={[
      { key: "name", label: "Name", placeholder: "nas-for-guests", help: texts.name5 },
      { key: "domain", label: "Hostname", placeholder: "nas.example.com", help: texts.domain3 },
      { key: "type", label: "Record type", help: texts.type, type: "choice", options: () => [{ value: "A", label: "A (IPv4)" }, { value: "AAAA", label: "AAAA (IPv6)" }, { value: "CNAME", label: "CNAME (alias)" }] },
      { key: "value", label: "Answer", help: texts.value, placeholder: "192.168.1.10" },
      { key: "group", label: "Client scope", help: texts.group, type: "choice", none: "All clients", options: groups },
      { key: "ttl", label: "TTL (seconds)", help: texts.ttl, type: "number", placeholder: "300" },
      disabledField,
    ]}
  />
);

/** A setting of Nexora, with what the firewall uses when nothing else is chosen. */
type Option = Field & { usual: string; /** The input shows the value divided by this. */ unit?: number };
const validates = (i: Item) => Boolean(i["dnssec.validation"]);
const recurses = (i: Item) => i["resolution.mode"] === "recursive";
const resolving: Option[] = [
  { key: "resolution.mode", usual: "forward", label: "Resolver mode", type: "choice", options: () => [{ value: "forward", label: "Forwarding" }, { value: "recursive", label: "Recursive" }], help: texts.resolutionMode },
  { key: "resolver.strategy", usual: "ordered", label: "Upstream selection", help: texts.resolverStrategy, type: "choice", options: () => [{ value: "ordered", label: "Failover (in order)" }, { value: "fastest", label: "Lowest latency" }, { value: "parallel", label: "Parallel queries" }], show: (i) => !recurses(i) },
  { key: "resolver.parallel_max", usual: "0", label: "Maximum parallel queries", type: "number", help: texts.resolverParallelMax, show: (i) => !recurses(i) && i["resolver.strategy"] === "parallel" },
  { key: "dnssec.validation", usual: "false", label: "DNSSEC validation", type: "check", help: texts.dnssecValidation },
  { key: "dnssec.validate_forwarded", usual: "false", label: "Validate forwarded answers", help: texts.dnssecValidateForwarded, type: "check", show: validates },
  { key: "dnssec.rfc5011", usual: "false", label: "Automatic trust anchor updates (RFC 5011)", help: texts.dnssecRfc5011, type: "check", show: validates },
  { key: "resolver.rebind_protection", usual: "false", label: "DNS rebinding protection", type: "check", help: texts.resolverRebindProtection },
  { key: "resolver.rebind_allow_domains", usual: "", label: "Rebinding protection exceptions", help: texts.resolverRebindAllowDomains, type: "list", placeholder: "corp.example", show: (i) => Boolean(i["resolver.rebind_protection"]) },
  { key: "access_control.allow_cidrs", usual: "0.0.0.0/0 ::/0", label: "Recursion ACL", net: { take: "network" }, type: "list", placeholder: "192.168.0.0/16", help: texts.accessControlAllowCidrs },
  { key: "access_control.authoritative_allow_cidrs", usual: "0.0.0.0/0 ::/0", label: "Authoritative query ACL", help: texts.accessControlAuthoritativeAllowCidrs, net: { take: "network" }, type: "list", placeholder: "0.0.0.0/0" },
  { key: "resolver.cache_max_bytes", usual: String(32 << 20), unit: 1 << 20, label: "Cache size (MB)", help: texts.resolverCacheMaxBytes, type: "number", more: true },
  { key: "resolver.cache_min_ttl", usual: "0", label: "Minimum TTL (seconds)", help: texts.resolverCacheMinTtl, type: "number", more: true },
  { key: "resolver.cache_max_ttl", usual: "86400", label: "Maximum TTL (seconds)", help: texts.resolverCacheMaxTtl, type: "number", more: true },
  { key: "resolver.cache_negative_max_ttl", usual: "3600", label: "Negative cache TTL (seconds)", help: texts.resolverCacheNegativeMaxTtl, type: "number", more: true },
  { key: "resolver.cache_stale_window", usual: "3600", label: "Serve stale (seconds)", help: texts.resolverCacheStaleWindow, type: "number", more: true },
  { key: "resolver.block_ttl", usual: "60", label: "TTL of blocked answers (seconds)", help: texts.resolverBlockTtl, type: "number", more: true },
  { key: "resolution.qname_minimisation", usual: "true", label: "QNAME minimisation", help: texts.resolutionQnameMinimisation, type: "check", more: true, show: recurses },
  { key: "resolution.aggressive_nsec", usual: "false", label: "Aggressive NSEC caching", help: texts.resolutionAggressiveNsec, type: "check", more: true, show: (i) => recurses(i) && validates(i) },
  { key: "resolution.max_upstream_queries", usual: "100", label: "Maximum upstream queries per request", help: texts.resolutionMaxUpstreamQueries, type: "number", more: true, show: recurses },
  { key: "resolution.max_delegation_depth", usual: "32", label: "Maximum delegation depth", help: texts.resolutionMaxDelegationDepth, type: "number", more: true, show: recurses },
  { key: "resolution.authority_port", usual: "53", label: "Authoritative server port", help: texts.resolutionAuthorityPort, type: "number", more: true, show: recurses },
  { key: "resolution.recursor_cache_max_bytes", usual: String(64 << 20), unit: 1 << 20, label: "Infrastructure cache (MB)", help: texts.resolutionRecursorCacheMaxBytes, type: "number", more: true, show: recurses },
  { key: "resolution.root_hints", usual: "[]", label: "Custom root hints (JSON)", help: texts.resolutionRootHints, more: true, show: recurses },
];

/** Traces of queries. They are on the page Telemetry. */
const tracing: Option[] = [
  { key: "resolver.otlp_endpoint", usual: "", label: "OTLP trace endpoint", help: texts.resolverOtlpEndpoint, placeholder: "http://192.168.1.20:4317" },
  { key: "resolver.trace_sample_one_in", usual: "0", label: "Trace sampling (1 in N)", type: "number", help: texts.resolverTraceSampleOneIn },
  { key: "resolver.trace_slow_threshold_us", usual: "100000", unit: 1000, label: "Trace threshold (ms)", help: texts.resolverTraceSlowThresholdUs, type: "number" },
];

const shownValue = (o: Option, v: string): unknown => (o.type === "check" ? v === "true" : o.type === "number" ? Number(v) / (o.unit ?? 1) : o.type === "list" ? v.split(/\s+/).filter(Boolean) : v);
const storedValue = (o: Option, v: unknown) => (o.type === "check" ? String(v === true) : o.type === "number" ? String(Math.round(Number(v) * (o.unit ?? 1))) : o.type === "list" ? ((v as string[] | undefined) ?? []).join(" ") : String(v ?? ""));
const empty = (v: unknown) => v === undefined || v === "" || (Array.isArray(v) && !v.length);

/** What differs from the usual, in words, and a dialog with all of it. */
function Options({ config, title, about, options }: { config: Config; title: string; about: About; options: Option[] }) {
  const edit = useEdit();
  const { operate } = useRights();
  const { data } = useDraft();
  const [open, setOpen] = useState(false);
  const set = (config.dnsFilter?.options ?? []).filter((s) => tracing.some((o) => o.key === s.name) === (options === tracing));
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
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5" data-field="options">
        <div className="min-w-0">
          <h2 className="flex items-center gap-1.5 font-semibold">
            {title} <Help title={title} about={about} />
          </h2>
        </div>
        <Button disabled={!operate} onClick={() => setOpen(true)}>
          <Pencil size={15} /> Change
        </Button>
      </div>
      <dl className="grid gap-x-8 gap-y-3 border-t border-line px-4 py-4 text-sm sm:grid-cols-2 xl:grid-cols-3">
        {set.length === 0 && <p className="col-span-full text-soft">Default settings</p>}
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
          title={title}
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

/** For the page Telemetry. Without the DNS filter there is nothing to trace. */
export function DnsTracing({ config }: { config: Config }) {
  const filter = config.dnsFilter;
  if (!filter?.enabled && scope.kind !== "shared" && !filter?.options?.some((s) => tracing.some((o) => o.key === s.name))) return null;
  return <Options config={config} title="DNS query tracing" about={texts.dnsQueryTracing} options={tracing} />;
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
      <PageHead title="DNS servers" />
      <div className="mb-4 space-y-2 empty:hidden">
        <FilterNotice />
      </div>
      <Path config={config} />
      <div className="my-4 space-y-4">
        <Section part={{ key: "dns", title: "DNS servers", about: texts.dnsServers, fields: servers }} config={config} />
        <Section part={{ key: "dns", title: "Local DNS records", fields: ownNames }} config={config} look="plain" />
        {onFirewall && <Section part={{ key: "system", title: "System DNS servers", fields: itself }} config={config} look="plain" />}
      </div>
      {shown ? (
        <Group title="DNS filter resolver" about={texts.dnsFilterResolver}>
          <Options config={config} title="Resolver settings" about={texts.resolverSettings} options={resolving} />
          <Upstreams />
          <ForwardZones />
          <Rewrites />
        </Group>
      ) : (
        <p className="text-sm text-soft">
          DNSSEC validation, recursion and DNS rewrites need <Link to="/dns-filtering">DNS filtering</Link>.
        </p>
      )}
    </>
  );
}
