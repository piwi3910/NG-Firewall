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

const first = { highest: "Highest, such as calls", high: "High, such as video", normal: "Normal", low: "Low, such as downloads" };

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

/** Only the objects. Policies and standards say what they hold for. */
export const Shaping = () => (
  <CollectionPage
    name="bandwidths"
    noun="bandwidth"
    title="Traffic shaping"
    about="Bandwidths: a highest speed, a priority or both. They do nothing by themselves. A policy chooses one, and says for which devices, zones, apps, marks and times it holds."
    empty="No bandwidth yet. Add one, then choose it in a policy."
    fresh={() => ({ name: "" })}
    columns={[
      nameColumn,
      { head: "Download", cell: (i) => (i.downloadMbit ? `${i.downloadMbit} Mbit/s` : "—") },
      { head: "Upload", cell: (i) => (i.uploadMbit ? `${i.uploadMbit} Mbit/s` : "—") },
      { head: "Shared by", cell: (i) => (!i.downloadMbit && !i.uploadMbit ? "—" : i.share === "each" ? "each address has it for itself" : "all together") },
      { head: "Priority", cell: (i) => (i.priority ? <Tag>{String(i.priority)}</Tag> : "by the marks in the packets") },
      { head: "Used by", cell: (i) => <UsedBy name={String(i.name)} /> },
      { head: "Traffic", live: true, cell: (i) => <Traffic name={String(i.name)} /> },
    ]}
    fields={[
      nameField,
      descriptionField,
      { key: "downloadMbit", label: "Download speed (Mbit/s)", type: "number", placeholder: "No limit", help: "Towards the side that opened the connection" },
      { key: "uploadMbit", label: "Upload speed (Mbit/s)", type: "number", placeholder: "No limit", help: "From the side that opened the connection" },
      { key: "share", label: "The speed is for", type: "choice", none: "All connections together", options: () => [{ value: "each", label: "Each address that opens connections" }], show: (i) => !!i.downloadMbit || !!i.uploadMbit },
      { key: "priority", label: "Priority while the line is full", type: "choice", none: "By the marks in the packets (DSCP)", options: () => Object.entries(first).map(([value, label]) => ({ value, label })), help: "Needs the speed of the internet connection, see the page Internet lines" },
    ]}
  />
);

type Service = components["schemas"]["DynamicDnsService"];

/** What older firewalls know, which have no list. */
const oldServices: Service[] = [
  { code: "cloudflare", name: "Cloudflare", password: { label: "API token" } },
  { code: "dyndns2", name: "DynDNS protocol (No-IP, Dynu and others)", server: { label: "Server" }, username: { label: "User name" }, password: { label: "Password" } },
  { code: "url", name: "Own web address", address: { label: "Web address" }, username: { label: "User name", optional: true }, password: { label: "Password or token", optional: true } },
];

const serviceOptions = (services: Service[]) => () => {
  const group = (s: Service) => (s.other ? "Not in the list" : s.popular ? "Often used" : s.host ? "Companies that manage domains" : "Dynamic DNS services");
  const order = ["Often used", "Dynamic DNS services", "Companies that manage domains", "Not in the list"];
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
          none: s.accountOnly ? undefined : "None, sign in here",
          help: s.accountOnly ? `${s.name} needs one. Certificates can use it too` : "The same accounts as for certificates",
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
      noun="name"
      keyField="hostname"
      title="Dynamic DNS"
      about="DDNS: names on the internet that follow the address your provider gives you."
      empty="No names yet."
      fresh={() => ({ hostname: "", interface: "", provider: "cloudflare" })}
      columns={[
        { head: "Name", cell: (i) => <span className="font-mono">{String(i.hostname)}</span> },
        { head: "Follows", cell: (i) => <span className="font-mono">{String(i.interface)}</span> },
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
        { key: "hostname", label: "Name", placeholder: "home.example.com" },
        { key: "interface", label: "Interface", type: "choice", options: names("interfaces") },
        {
          key: "provider", label: "Service", type: "choice", options: serviceOptions(services),
          // What belongs to one service means nothing to another.
          then: () => ({ account: undefined, username: undefined, password: undefined, record: undefined }),
        },
        ...services.flatMap(serviceFields),
        { key: "hostPart", label: "Or the IPv6 address of a device, ending with", placeholder: "::10", show: ipv6, help: "Then choose the interface the device is connected to. Only its IPv6 address is published" },
        { key: "ipv6", label: "Also publish the IPv6 address", type: "check", show: (i) => ipv6(i) && !i.hostPart },
        disabledField,
      ]}
    />
  );
}

const parts: Part[] = [
  {
    key: "mdns",
    title: "Device discovery",
    about: "Lets phones find printers, speakers and televisions in another network. A policy must still allow the connections between them.",
    fields: [{ key: "interfaces", label: "Between interfaces", type: "list", only: true, options: names("interfaces"), help: "Choose at least two. Empty turns it off" }],
  },
  {
    key: "igmpProxy",
    title: "Television from the provider",
    about: "Passes on the channels that receivers ask for. It also needs a policy from the zone of the provider to the zone of the receivers.",
    fields: [
      { key: "upstream", label: "Comes in on", type: "choice", none: "Off", options: names("interfaces") },
      { key: "downstream", label: "Receivers are on", type: "list", only: true, options: names("interfaces") },
      { key: "ipv6", label: "Also over IPv6", type: "check" },
    ],
  },
];

export function Discovery() {
  const { data, error } = useDraft();
  if (!data) return <p className="text-soft">{error?.message ?? "Loading…"}</p>;
  return (
    <>
      <PageHead title="mDNS and IGMP" about="Device discovery and television: lets phones find printers and speakers in other networks, and brings the television of your provider to them." />
      <div className="grid items-start gap-5 xl:grid-cols-2">
        {parts.map((p) => (
          <Section key={p.key} part={p} config={data.config} />
        ))}
      </div>
    </>
  );
}
