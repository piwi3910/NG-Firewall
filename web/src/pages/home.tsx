import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { client, take, useDraft } from "../api";
import { CollectionPage, Words } from "../collection";
import type { Item } from "../form";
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

const providers = [
  { value: "cloudflare", label: "Cloudflare" },
  { value: "dyndns2", label: "DynDNS protocol (No-IP, Dynu and others)" },
  { value: "url", label: "Own web address" },
];

export function DynamicDns() {
  const live = useQuery({ queryKey: ["dynamic-dns"], queryFn: () => take(client.GET("/status/dynamic-dns")), refetchInterval: 5000, enabled: onFirewall });
  const is = (...t: string[]) => (i: Item) => t.includes(String(i.provider));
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
        { head: "Provider", cell: (i) => providers.find((p) => p.value === i.provider)?.label },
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
        { key: "provider", label: "Provider", type: "choice", options: () => providers },
        { key: "server", label: "Server", placeholder: "dynupdate.no-ip.com", show: is("dyndns2") },
        { key: "url", label: "Web address", show: is("url"), help: "{hostname}, {ip}, {ip6}, {username} and {password} are filled in" },
        { key: "username", label: "User name", show: is("dyndns2", "url") },
        { key: "password", label: "Password or API token", type: "password", help: "For Cloudflare, a token that may edit the DNS records of this domain" },
        { key: "ipv6", label: "Also publish the IPv6 address", type: "check", show: (i) => !i.hostPart },
        { key: "hostPart", label: "Or the IPv6 address of a device, ending with", placeholder: "::10", help: "Then choose the interface the device is connected to. Only its IPv6 address is published" },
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
      <PageHead title="Discovery and TV" about="mDNS and IGMP proxy: lets phones find printers and speakers in other networks, and brings the television of your provider to them." />
      <div className="grid items-start gap-5 xl:grid-cols-2">
        {parts.map((p) => (
          <Section key={p.key} part={p} config={data.config} />
        ))}
      </div>
    </>
  );
}
