import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { client, take, useDraft } from "../api";
import { CollectionPage, Words } from "../collection";
import type { Field, Item } from "../form";
import { making } from "../making";
import type { components } from "../schema";
import { bytes, PageHead, Tag, when } from "../ui";
import { openAt } from "../policy";
import { descriptionField, disabledField, nameColumn, nameField, names } from "./collections";
import { type Part, Section } from "./system";
import { live as onFirewall } from "../scope";
import { texts } from "../texts/home";
import { texts as sqmTexts } from "../texts/sqm";

const first = { highest: "Highest (real-time, voice)", high: "High (interactive video)", normal: "Normal", low: "Low (bulk)" };

/** What went through a bandwidth since it last changed. */
function Traffic({ name }: { name: string }) {
  const status = useQuery({ queryKey: ["bandwidths"], queryFn: () => take(client.GET("/status/bandwidths")), refetchInterval: 5000 });
  const s = status.data?.find((b) => b.name === name);
  if (!s) return "—";
  return (
    <span title={`${s.droppedPackets.toLocaleString()} packets dropped to hold the speed. Some are normal.`}>
      {bytes(s.downloadBytes)} down, {bytes(s.uploadBytes)} up
    </span>
  );
}

/** The policies and standards that choose a bandwidth. */
function UsedBy({ name }: { name: string }) {
  const c = useDraft().data?.config;
  const all = [
    ...(c?.policies ?? []).filter((p) => p.bandwidth === name).map((p) => ({ name: p.name, list: "policies" })),
    ...(c?.ruleSets ?? []).filter((s) => s.policies?.some((p) => p.bandwidth === name)).map((s) => ({ name: s.name, list: "ruleSets" })),
    ...(c?.standards ?? []).filter((s) => s.bandwidth === name).map((s) => ({ name: s.name, list: "standards" })),
  ];
  if (!all.length) return <span className="text-soft">no policy yet</span>;
  return (
    <span className="flex flex-wrap gap-x-2">
      {all.map((u) => (
        <Link key={u.list + u.name} className="text-link" to={openAt(u.list === "ruleSets" ? "/rule-sets" : "/policies", u.list, u.name)}>
          {u.name}
        </Link>
      ))}
    </span>
  );
}

/** The shaper of each WAN interface. It belongs to the line, so no policy names it. */
const sqm = (
  <CollectionPage
    part
    name="shaping"
    noun="SQM interface"
    keyField="interface"
    title="Bufferbloat control (SQM)"
    about={sqmTexts.sqm}
    empty="SQM is off on all interfaces."
    fresh={() => ({ interface: "" })}
    columns={[
      { head: "WAN interface", cell: (i) => <Link className="font-mono text-link" to={openAt("/interfaces", "interfaces", i.interface)}>{String(i.interface)}</Link> },
      { head: "Download", cell: (i) => (i.downloadMbit ? `${i.downloadMbit} Mbit/s` : "—") },
      { head: "Upload", cell: (i) => (i.uploadMbit ? `${i.uploadMbit} Mbit/s` : "—") },
      { head: "Per-packet overhead", cell: (i) => `${i.overhead ?? 44} bytes` },
    ]}
    fields={[
      { key: "interface", label: "WAN interface", type: "choice", options: names("interfaces"), help: sqmTexts.interface },
      { key: "downloadMbit", label: "Download rate (Mbit/s)", type: "number", help: sqmTexts.download },
      { key: "uploadMbit", label: "Upload rate (Mbit/s)", type: "number", help: sqmTexts.upload },
      { key: "overhead", label: "Per-packet overhead (bytes)", type: "number", placeholder: "44", help: sqmTexts.overhead },
      disabledField,
    ]}
  />
);

/** The objects, for which policies and standards say what they hold for, and below them SQM. */
export const Shaping = () => (
  <CollectionPage
    name="bandwidths"
    noun="bandwidth"
    title="Traffic shaping"
    about={texts.trafficShaping}
    empty="No bandwidth yet. Add one, then choose it in a policy."
    fresh={() => ({ name: "" })}
    columns={[
      nameColumn,
      { head: "Download", cell: (i) => (i.downloadMbit ? `${i.downloadMbit} Mbit/s` : "—") },
      { head: "Upload", cell: (i) => (i.uploadMbit ? `${i.uploadMbit} Mbit/s` : "—") },
      { head: "Scope", cell: (i) => (!i.downloadMbit && !i.uploadMbit ? "—" : i.share === "each" ? "per source IP" : "shared") },
      { head: "Priority", cell: (i) => (i.priority ? <Tag>{String(i.priority)}</Tag> : "by DSCP") },
      { head: "Used by", cell: (i) => <UsedBy name={String(i.name)} /> },
      { head: "Traffic", live: true, cell: (i) => <Traffic name={String(i.name)} /> },
    ]}
    fields={[
      nameField,
      descriptionField,
      { key: "downloadMbit", label: "Download bandwidth (Mbit/s)", type: "number", placeholder: "No limit", help: texts.downloadMbit },
      { key: "uploadMbit", label: "Upload bandwidth (Mbit/s)", type: "number", placeholder: "No limit", help: texts.uploadMbit },
      { key: "share", label: "Scope", help: texts.share, type: "choice", none: "Shared by all sessions", options: () => [{ value: "each", label: "Per source IP" }], show: (i) => !!i.downloadMbit || !!i.uploadMbit },
      { key: "priority", label: "Queue priority", type: "choice", none: "By DSCP", options: () => Object.entries(first).map(([value, label]) => ({ value, label })), help: texts.priority },
    ]}
  >
    {sqm}
  </CollectionPage>
);

type Service = components["schemas"]["DynamicDnsService"];

/** What older firewalls know, which have no list. */
const oldServices: Service[] = [
  { code: "cloudflare", name: "Cloudflare", password: { label: "API token" } },
  { code: "dyndns2", name: "DynDNS protocol (No-IP, Dynu and others)", server: { label: "Server" }, username: { label: "Username" }, password: { label: "Password" } },
  { code: "url", name: "Own web address", address: { label: "URL" }, username: { label: "Username", optional: true }, password: { label: "Password or token", optional: true } },
];

const serviceOptions = (services: Service[]) => () => {
  const group = (s: Service) => (s.other ? "Not in the list" : s.popular ? "Often used" : s.host ? "DNS providers" : "Dynamic DNS services");
  const order = ["Often used", "Dynamic DNS services", "DNS providers", "Not in the list"];
  return services.map((s) => ({ value: s.code, label: s.name, group: group(s) })).sort((a, b) => order.indexOf(a.group) - order.indexOf(b.group));
};

/** The inputs that a service needs. */
function serviceFields(s: Service): Field[] {
  const only = (i: Item) => i.provider === s.code;
  const own = (i: Item) => only(i) && !s.accountOnly && !(s.account && i.account);
  const ask = (key: string, need: Service["username"], rest?: Partial<Field>): Field[] =>
    need ? [{ key, label: need.label + (need.optional ? " (optional)" : ""), help: need.help, show: own, ...rest }] : [];
  return [
    ...(s.account
      ? [{
          key: "account", label: "DNS account", type: "choice" as const, show: only,
          none: s.accountOnly ? undefined : "None, enter credentials",
          help: texts.account,
          options: making((c) => (c.dnsAccounts ?? []).filter((a) => a.provider === s.account).map((a) => ({ value: a.name })), { kind: "dnsAccounts", with: { provider: s.account } }),
        }]
      : []),
    ...ask("server", s.server),
    ...ask("url", s.address),
    ...ask("username", s.username),
    ...ask("password", s.password, { type: "password" }),
    ...ask("record", s.record),
  ];
}

export function DynamicDns() {
  const live = useQuery({ queryKey: ["dynamic-dns"], queryFn: () => take(client.GET("/status/dynamic-dns")), refetchInterval: 5000, enabled: onFirewall });
  const services = useQuery({ queryKey: ["dynamic-dns-services"], queryFn: () => take(client.GET("/dynamic-dns-services")), staleTime: Infinity, retry: false }).data ?? oldServices;
  const ipv6 = (i: Item) => !services.find((s) => s.code === i.provider)?.ipv4Only;
  return (
    <CollectionPage
      name="dynamicDns"
      noun="dynamic DNS name"
      keyField="hostname"
      title="Dynamic DNS"
      about={texts.dynamicDns}
      empty="No names yet."
      fresh={() => ({ hostname: "", interface: "", provider: "cloudflare" })}
      columns={[
        { head: "Name", cell: (i) => <span className="font-mono">{String(i.hostname)}</span> },
        { head: "Interface", cell: (i) => <span className="font-mono">{String(i.interface)}</span> },
        { head: "Service", cell: (i) => services.find((s) => s.code === i.provider)?.name ?? String(i.provider) },
        {
          head: "State", live: true,
          cell: (i) => {
            const s = live.data?.find((x) => x.hostname === i.hostname);
            if (!s || i.disabled) return <Tag>not running</Tag>;
            if (s.error) return <Tag tone="bad">failed</Tag>;
            return s.updated ? <Tag tone="good">up to date</Tag> : <Tag>waiting</Tag>;
          },
        },
        {
          head: "Last update", live: true,
          cell: (i) => {
            const s = live.data?.find((x) => x.hostname === i.hostname);
            return (
              <>
                <Words of={s?.addresses} any="—" />
                {s?.updated && <p className="mt-1 text-xs text-soft">{when(s.updated)}</p>}
                {s?.error && <p className="mt-1 max-w-sm text-xs text-bad">{s.error}</p>}
              </>
            );
          },
        },
      ]}
      fields={[
        { key: "hostname", label: "Name", help: texts.hostname, placeholder: "home.example.com" },
        { key: "interface", label: "Interface", help: texts.interface, type: "choice", options: names("interfaces") },
        {
          key: "provider", label: "Service", help: texts.provider, type: "choice", options: serviceOptions(services),
          // What belongs to one service means nothing to another.
          then: () => ({ account: undefined, username: undefined, password: undefined, record: undefined }),
        },
        ...services.flatMap(serviceFields),
        { key: "hostPart", label: "IPv6 interface ID of a device", placeholder: "::10", show: ipv6, help: texts.hostPart },
        { key: "ipv6", label: "Update AAAA record", help: texts.ipv6, type: "check", show: (i) => ipv6(i) && !i.hostPart },
        disabledField,
      ]}
    />
  );
}

const parts: Part[] = [
  {
    key: "mdns",
    title: "mDNS repeater",
    about: texts.mDNSRepeater,
    fields: [{ key: "interfaces", label: "Interfaces", type: "list", only: true, options: names("interfaces"), help: texts.interfaces }],
  },
  {
    key: "igmpProxy",
    title: "IGMP proxy",
    about: texts.igmpProxy,
    fields: [
      { key: "upstream", label: "Upstream interface", help: texts.upstream, type: "choice", none: "Off", options: names("interfaces") },
      { key: "downstream", label: "Downstream interfaces", help: texts.downstream, type: "list", only: true, options: names("interfaces") },
      { key: "ipv6", label: "MLD proxy (IPv6)", help: texts.ipv6_2, type: "check" },
    ],
  },
];

export function Discovery() {
  const { data, error } = useDraft();
  if (!data) return <p className="text-soft">{error?.message ?? "Loading…"}</p>;
  return (
    <>
      <PageHead title="mDNS and IGMP" />
      <div className="space-y-4">
        {parts.map((p) => (
          <Section key={p.key} part={p} config={data.config} />
        ))}
      </div>
    </>
  );
}
