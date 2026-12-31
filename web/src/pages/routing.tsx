import { useQuery } from "@tanstack/react-query";
import { Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { type Config, client, samePath, take, useDraft, useEdit } from "../api";
import { CollectionPage, type Column, Words } from "../collection";
import { choices, Editor, type Field, type Item } from "../form";
import { Button, Cell, duration, IconButton, Notice, PageHead, Panel, Table, Tag } from "../ui";
import { mono } from "./live";
import { sdwanHubs, sdwanLines, sdwanQualities } from "./sdwan";
import { descriptionField, disabledField, nameColumn, nameField, names, routeTunnels, tagOptions, tagsField, tagWords, text } from "./collections";
import { fixedObjects, monitors } from "../objects";
import { live as onFirewall } from "../scope";
import { serviceOptions } from "../services";

const prefer = {
  order: "the first line in the list",
  latency: "the shortest delay",
  jitter: "the steadiest delay",
  loss: "the least loss",
  share: "divide connections over all",
};
const steered = (i: Item) => !i.normal && !i.gateway && !i.interface && (!!(i.lines as string[] | undefined)?.length || !!i.site);

export const PolicyRoutes = () => (
  <CollectionPage
    name="policyRoutes"
    noun="policy route"
    title="Policy routes"
    about="Policy-based routing (PBR): send chosen traffic another way than the routing table says, such as over a second internet line. The first match decides. Whether traffic is allowed is up to the policies."
    ordered
    empty="No policy routes. All traffic follows the routing table."
    fresh={() => ({ name: "", from: "" })}
    columns={[
      nameColumn,
      { head: "From zone", cell: text("from") },
      { head: "Source", cell: (i) => <><Words of={i.sources} any="any" />{tagWords(i)}</> },
      { head: "Destination", cell: (i) => <Words of={i.destinations} any="whatever takes the default route" /> },
      { head: "Service", cell: (i) => <Words of={i.services} any="any" /> },
      {
        head: "Way out",
        cell: (i) => (
          <span className="flex flex-wrap items-center gap-1.5">
            {i.normal ? "routing table" : i.lines || i.site ? <Words of={i.lines} any="any line" /> : mono(i.gateway || i.interface)}
            {i.site ? <Tag>through {String(i.site)}</Tag> : null}
            {i.prefer && i.prefer !== "order" ? <Tag>{prefer[i.prefer as keyof typeof prefer]}</Tag> : null}
            {i.quality ? <Tag>{String(i.quality)}</Tag> : null}
            {i.strict ? <Tag>strict</Tag> : null}
          </span>
        ),
      },
    ]}
    fields={[
      nameField,
      descriptionField,
      { key: "from", label: "From zone", type: "choice", options: names("zones") },
      { key: "sources", label: "Sources", type: "list", only: true, options: names("addresses"), help: "Empty means any address" },
      { key: "destinations", label: "Destinations", type: "list", only: true, options: names("addresses"), help: "Empty means everything that would take the default route, so other inside networks stay reachable" },
      { key: "services", label: "Services", type: "list", only: true, options: serviceOptions, help: "Empty means any service" },
      { ...tagsField, help: "One of them is enough. Only tagging rules count, because policies decide later. Empty means any traffic" },
      { key: "normal", label: "Follow the routing table, as an exception to the entries below", type: "check" },
      { key: "gateway", label: "Next router", options: fixedObjects, placeholder: "198.51.100.1", show: (i) => !i.normal && !steered(i), help: "Leave this empty for an interface that knows its own" },
      { key: "interface", label: "Or through interface", type: "choice", none: "None", options: names("interfaces"), show: (i) => !i.normal && !i.gateway && !steered(i), help: "For PPPoE, DHCP and tunnels" },
      { key: "lines", label: "SD-WAN lines", type: "list", only: true, options: sdwanLines, show: (i) => !i.normal && !i.gateway && !i.interface, help: "The best of them is used. Traffic to other sites takes the tunnels over these lines" },
      { key: "site", label: "Through an SD-WAN hub", type: "choice", none: "No, directly", options: sdwanHubs, show: (i) => !i.normal && !i.gateway && !i.interface, help: "Sends all this traffic to that site first, such as to use its internet connection" },
      { key: "prefer", label: "Prefer", type: "choice", none: prefer.order, options: () => Object.entries(prefer).filter(([value]) => value !== "order").map(([value, label]) => ({ value, label })), show: steered },
      { key: "quality", label: "Needed quality", type: "choice", none: "Any line that works", options: sdwanQualities, show: steered, help: "A line that is worse is only used when no other is good enough" },
      { key: "strict", label: "Drop the traffic while this way is down", type: "check", show: (i) => !i.normal, help: "Otherwise it follows the routing table meanwhile" },
      disabledField,
    ]}
  />
);

export const Vrfs = () => (
  <CollectionPage
    name="vrfs"
    noun="VRF"
    title="VRFs"
    about="Separate routing tables. Interfaces in one do not see the routes of others, and may use the same addresses. Interfaces in no VRF share the main table."
    empty="No VRFs. All interfaces share the main routing table."
    fresh={() => ({ name: "", interfaces: [] })}
    columns={[
      nameColumn,
      { head: "Interfaces", cell: (i) => <Words of={i.interfaces} any="none" /> },
      { head: "Static routes", cell: (i) => <Words of={((i.routes as Item[] | undefined) ?? []).map((r) => r.destination)} any="none" /> },
    ]}
    fields={[
      { ...nameField, help: "Up to 15 letters, digits, dashes and underscores" },
      descriptionField,
      { key: "interfaces", label: "Interfaces", type: "list", only: true, options: names("interfaces") },
      {
        key: "routes",
        label: "Static routes",
        type: "items",
        fresh: { destination: "", gateway: "" },
        fields: [
          { key: "destination", label: "Destination", placeholder: "10.20.0.0/16" },
          { key: "gateway", label: "Gateway", options: fixedObjects, placeholder: "192.168.1.2" },
          { key: "tag", label: "Tag", type: "choice", none: "None", options: tagOptions },
          { key: "interface", label: "Or into a tunnel", type: "choice", none: "No tunnel", options: routeTunnels },
          { key: "metric", label: "Metric", type: "number" },
          { key: "monitor", label: "Monitor", type: "choice", none: "None", options: monitors },
          { key: "backupGateway", label: "Gateway while the monitor is down", options: fixedObjects },
        ],
      },
    ]}
  />
);

/** One protocol: a few settings, and lists of neighbors or interfaces. */
type Part = {
  key: string;
  title: string;
  about: string;
  settings: Field[];
  lists: { key: string; noun: string; keyField: string; columns: Column[]; fields: Field[]; empty: string }[];
};

const ports = names("interfaces");
const port: Field = { key: "interface", label: "Interface", type: "choice", options: ports };
const passive: Field = { key: "passive", label: "Do not look for neighbors here, only announce the network", type: "check" };
const bfd: Field = { key: "bfd", label: "Detect a dead neighbor within a second (BFD)", type: "check", help: "The neighbor must have it on too" };
const pointToPoint: Field = { key: "pointToPoint", label: "Only one neighbor can be on this link", type: "check" };
const secret = (help: string): Field => ({ key: "password", label: "Shared password", type: "password", help });
const sources = (...protocols: string[]): Field => ({
  key: "redistribute",
  label: "Also announce routes from",
  type: "list",
  only: true,
  options: choices("connected", "static", ...protocols),
  help: "Connected means the networks of the firewall itself",
});
const onlyTagged: Field = {
  key: "redistributeTags",
  label: "Of those, only routes with these tags",
  type: "list",
  only: true,
  options: tagOptions,
  show: (i) => Boolean((i.redistribute as string[] | undefined)?.length),
  help: "Empty announces them all. The networks of the firewall itself have no tag",
};
const defaultRoute: Field = { key: "defaultRoute", label: "Announce the way to the internet", type: "check" };
const flags = (...of: [string, string][]): Column => ({
  head: "Options",
  cell: (i) => (
    <span className="flex flex-wrap gap-1.5">
      {of.filter(([k]) => i[k]).map(([k, label]) => (
        <Tag key={k}>{label}</Tag>
      ))}
    </span>
  ),
});
const portColumn: Column = { head: "Interface", cell: (i) => mono(i.interface) };

const parts: Part[] = [
  {
    key: "bgp",
    title: "BGP",
    about: "Between networks of different owners, or many sites",
    settings: [
      { key: "as", label: "Autonomous system number", type: "number", placeholder: "65001", help: "BGP is on when this is set. 64512 to 65534 are free for private use" },
      { key: "networks", label: "Networks to announce", type: "list", options: fixedObjects, placeholder: "10.1.0.0/16", help: "Each is announced only while the firewall has a route to it" },
      sources("ospf", "isis", "rip"),
      onlyTagged,
      { key: "maxPaths", label: "Equally good ways to use at the same time", type: "number", placeholder: "1" },
    ],
    lists: [
      {
        key: "neighbors",
        noun: "neighbor",
        keyField: "address",
        empty: "No BGP neighbors.",
        columns: [
          { head: "Neighbor", cell: (i) => <>{mono(i.address)}{i.description ? <p className="text-xs text-soft">{String(i.description)}</p> : null}</> },
          { head: "System", cell: (i) => mono(i.as) },
          { head: "Accepts", cell: (i) => <><Words of={i.accept} any="any network" />{tagWords({ tags: i.acceptTags })}</> },
          { head: "Is told", cell: (i) => <><Words of={i.announce} any="all networks" />{tagWords({ tags: i.announceTags })}</> },
          flags(["disabled", "off"], ["password", "password"], ["bfd", "BFD"], ["defaultRoute", "default route"], ["evpn", "EVPN"]),
        ],
        fields: [
          { key: "address", label: "Address of the neighbor", placeholder: "192.0.2.1" },
          descriptionField,
          { key: "as", label: "Autonomous system number", type: "number" },
          secret("Both sides need the same"),
          { key: "accept", label: "Accept only networks within", type: "list", only: true, options: names("addresses"), help: "Empty accepts everything it announces" },
          { key: "announce", label: "Announce only networks within", type: "list", only: true, options: names("addresses"), help: "Empty announces all" },
          { key: "tag", label: "Tag what it announces", type: "choice", none: "No tag", options: tagOptions, help: "A community that stands for another tag comes first" },
          { key: "acceptTags", label: "Accept only routes with these tags", type: "list", only: true, options: tagOptions, help: "By the community of the tag" },
          { key: "announceTags", label: "Announce only routes with these tags", type: "list", only: true, options: tagOptions },
          defaultRoute,
          bfd,
          { key: "source", label: "Connect from", options: ports, help: "Interface or address of this firewall. Empty chooses by itself" },
          { key: "multihop", label: "Hops the neighbor may be away", type: "number", placeholder: "Directly connected" },
          { key: "holdSeconds", label: "Silence after which the session ends, in seconds", type: "number", placeholder: "180" },
          { key: "nextHopSelf", label: "Announce this firewall as the next router", type: "check" },
          { key: "evpn", label: "Also exchange networks shared over sites (EVPN)", type: "check", help: "For VXLAN interfaces with EVPN. Only in the main routing table" },
          { key: "routeReflectorClient", label: "Pass on routes between neighbors of the own system", type: "check" },
          { key: "disabled", label: "Keep the session down", type: "check" },
        ],
      },
    ],
  },
  {
    key: "ospf",
    title: "OSPF",
    about: "Between the routers of one network",
    settings: [{ key: "ipv6", label: "Also for IPv6 (OSPFv3)", type: "check" }, sources("bgp", "isis", "rip"), onlyTagged, defaultRoute],
    lists: [
      {
        key: "interfaces",
        noun: "interface",
        keyField: "interface",
        empty: "OSPF is off. Add an interface to turn it on.",
        columns: [
          portColumn,
          { head: "Area", cell: (i) => mono(i.area || "0") },
          { head: "Cost", cell: (i) => mono(i.cost) },
          flags(["passive", "passive"], ["password", "password"], ["bfd", "BFD"], ["pointToPoint", "point to point"]),
        ],
        fields: [
          port,
          { key: "area", label: "Area", placeholder: "0" },
          passive,
          secret("Up to 16 characters. Not together with IPv6"),
          { key: "cost", label: "Cost", type: "number", placeholder: "From the speed of the link", help: "The lower sum wins" },
          { key: "priority", label: "Priority", type: "number", placeholder: "1", help: "The highest leads on a shared network. 0 never does" },
          { key: "helloSeconds", label: "Seconds between greetings", type: "number", placeholder: "10", help: "Must be the same on both sides" },
          pointToPoint,
          bfd,
        ],
      },
      {
        key: "areas",
        noun: "special area",
        keyField: "area",
        empty: "No special areas. All areas get all routes.",
        columns: [
          { head: "Area", cell: (i) => mono(i.area) },
          { head: "Type", cell: text("type") },
        ],
        fields: [
          { key: "area", label: "Area", placeholder: "5" },
          { key: "type", label: "Type", type: "choice", options: choices("stub", "totally-stub", "nssa"), help: "stub hides routes from outside OSPF, totally-stub also those of other areas, nssa lets the area bring in its own" },
        ],
      },
    ],
  },
  {
    key: "isis",
    title: "IS-IS",
    about: "Between the routers of one large network",
    settings: [
      { key: "area", label: "Area address", placeholder: "49.0001" },
      { key: "systemId", label: "System ID", placeholder: "From the router ID" },
      { key: "level", label: "Level", type: "choice", none: "level-2", options: choices("level-1", "level-1-2") },
      sources("bgp", "ospf", "rip"),
      onlyTagged,
      defaultRoute,
    ],
    lists: [
      {
        key: "interfaces",
        noun: "interface",
        keyField: "interface",
        empty: "IS-IS is off. Add an interface to turn it on.",
        columns: [portColumn, { head: "Metric", cell: (i) => mono(i.metric) }, flags(["passive", "passive"], ["password", "password"], ["bfd", "BFD"], ["pointToPoint", "point to point"])],
        fields: [port, passive, secret("Both sides need the same"), { key: "metric", label: "Metric", type: "number", placeholder: "10", help: "The lower sum wins" }, pointToPoint, bfd],
      },
    ],
  },
  {
    key: "rip",
    title: "RIP",
    about: "For old and very small devices",
    settings: [{ key: "ipv6", label: "Also for IPv6 (RIPng)", type: "check" }, sources("bgp", "ospf", "isis"), onlyTagged, defaultRoute],
    lists: [
      {
        key: "interfaces",
        noun: "interface",
        keyField: "interface",
        empty: "RIP is off. Add an interface to turn it on.",
        columns: [portColumn, flags(["passive", "only listens"], ["password", "password"])],
        fields: [port, { ...passive, label: "Only listen, without announcing" }, secret("Up to 16 characters. Not together with IPv6")],
      },
    ],
  },
];

const general: Field[] = [
  { key: "routerId", label: "Router ID", placeholder: "Automatic", help: "Identifies this router, written like an IPv4 address" },
  { key: "bfd.intervalMs", label: "Time between BFD tests, in milliseconds", type: "number", placeholder: "300" },
  { key: "bfd.multiplier", label: "BFD tests that may get lost", type: "number", placeholder: "3" },
];

/** What is being edited: settings, or an entry of a list when keyField is set. */
type Open = { title: string; part?: string; list?: Part["lists"][number]; fields: Field[]; item: Item; old?: string };

function at(config: Config, vrf: string): Item {
  const holder = vrf ? config.vrfs?.find((v) => v.name === vrf) : config;
  return ((holder?.routing as unknown) ?? {}) as Item;
}

export function Protocols() {
  const draft = useDraft();
  const edit = useEdit();
  const [vrf, setVrf] = useState("");
  const [open, setOpen] = useState<Open | null>(null);
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config, problems } = draft.data;
  const routing = at(config, vrf);
  const root = vrf ? ["vrfs", vrf, "routing"] : ["routing"];
  // Runs change on the routing settings of the chosen table.
  const change = (f: (routing: Item) => void) =>
    edit.mutateAsync((c) => {
      const holder = (vrf ? c.vrfs?.find((v) => v.name === vrf) : c) as { routing?: unknown } | undefined;
      if (!holder) throw new Error(`${vrf} no longer exists`);
      const r = { ...((holder.routing as Item) ?? {}) };
      f(r);
      for (const k of Object.keys(r)) if (r[k] && typeof r[k] === "object" && Object.keys(r[k] as Item).length === 0) delete r[k];
      holder.routing = Object.keys(r).length ? r : undefined;
    });
  const changeList = (part: string, list: string, f: (l: Item[]) => Item[]) =>
    change((r) => {
      const p = { ...((r[part] as Item) ?? {}) };
      const l = f([...((p[list] as Item[]) ?? [])]);
      if (l.length) p[list] = l;
      else delete p[list];
      r[part] = p;
    });
  const wrong = (path: string[]) =>
    problems
      .filter((p) => samePath(p.path, [...root, ...path]))
      .map((p) => (
        <p key={p.path.join("/") + p.message} className="mt-1 max-w-sm text-xs text-bad">
          {p.message}
        </p>
      ));
  const save = (item: Item) => {
    const { part, list, old } = open as Open;
    if (!part) return change((r) => void Object.assign(r, onFirewall ? { routerId: item.routerId, bfd: item.bfd } : { bfd: item.bfd }));
    if (!list) {
      // The lists of the protocol are not part of its settings.
      return change((r) => void (r[part] = item));
    }
    return changeList(part, list.key, (l) => {
      const i = l.findIndex((x) => String(x[list.keyField]) === old);
      if (i < 0) l.push(item);
      else l[i] = item;
      return l;
    });
  };
  return (
    <>
      <PageHead title="Routing protocols" about="BGP, OSPF and others: exchange routes with other routers. Each routing table has its own settings.">
        <Button onClick={() => setOpen({ title: "General settings", fields: general.filter((f) => onFirewall || f.key !== "routerId"), item: routing })}>
          <Pencil size={16} /> General settings
        </Button>
      </PageHead>
      {(config.vrfs ?? []).length > 0 && (
        <label className="mb-6 block max-w-xs">
          <span className="mb-2 block text-sm font-medium text-ink-2">Routing table</span>
          <select className="field" value={vrf} onChange={(e) => setVrf(e.target.value)}>
            <option value="">Main</option>
            {config.vrfs?.map((v) => (
              <option key={v.name}>{v.name}</option>
            ))}
          </select>
        </label>
      )}
      <div className="space-y-6">
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        {onFirewall && <Neighbors />}
        {onFirewall && <Evpn />}
        {parts.map((part) => {
          const now = (routing[part.key] as Item | undefined) ?? {};
          return (
            <Panel key={part.key}>
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4">
                <div>
                  <h2 className="font-semibold">{part.title}</h2>
                  <p className="text-sm text-soft">{part.about}</p>
                  {part.settings.flatMap((f) => wrong([part.key, f.key]))}
                </div>
                <Button onClick={() => setOpen({ title: `${part.title} settings`, part: part.key, fields: part.settings, item: now })}>
                  <Pencil size={16} /> Settings
                </Button>
              </div>
              <Summary fields={part.settings} item={now} />
              {part.lists.map((list) => {
                const items = (now[list.key] as Item[] | undefined) ?? [];
                const add = { title: `Add ${list.noun}`, part: part.key, list, fields: list.fields, item: {} };
                return (
                  <div key={list.key} className="border-t border-line first:border-t-0">
                    <Table head={[...list.columns.map((c) => c.head), ""]} empty={list.empty}>
                      {items.map((item) => {
                        const key = String(item[list.keyField]);
                        return (
                          <tr key={key} className={item.disabled ? "opacity-55" : ""}>
                            {list.columns.map((c, i) => (
                              <Cell key={c.head}>
                                {c.cell(item, config)}
                                {i === 0 && wrong([part.key, list.key, key])}
                              </Cell>
                            ))}
                            <Cell className="w-0 py-1">
                              <div className="flex justify-end">
                                <IconButton label={`Edit ${key}`} onClick={() => setOpen({ ...add, title: `Edit ${list.noun} ${key}`, item, old: key })}>
                                  <Pencil size={16} />
                                </IconButton>
                                <IconButton label={`Delete ${key}`} disabled={edit.isPending} onClick={() => void changeList(part.key, list.key, (l) => l.filter((x) => String(x[list.keyField]) !== key)).catch(() => {})}>
                                  <Trash2 size={16} />
                                </IconButton>
                              </div>
                            </Cell>
                          </tr>
                        );
                      })}
                    </Table>
                    <div className="px-5 pb-4">
                      <Button onClick={() => setOpen(add)}>
                        <Plus size={16} /> Add {list.noun}
                      </Button>
                    </div>
                  </div>
                );
              })}
            </Panel>
          );
        })}
      </div>
      {open && (
        <Editor
          title={open.title}
          fields={open.fields}
          initial={open.item}
          config={config}
          problems={problems}
          path={open.list ? (open.old === undefined ? [] : [...root, open.part ?? "", open.list.key, open.old]) : [...root, ...(open.part ? [open.part] : [])]}
          keyField={open.list?.keyField}
          taken={open.list && ((routing[open.part ?? ""] as Item | undefined)?.[open.list.key] as Item[] | undefined)?.map((x) => String(x[open.list?.keyField ?? ""])).filter((k) => k !== open.old)}
          onClose={() => setOpen(null)}
          onSave={save}
        />
      )}
    </>
  );
}

/** The settings that are set, in words. */
function Summary({ fields, item }: { fields: Field[]; item: Item }) {
  const set = fields.filter((f) => (Array.isArray(item[f.key]) ? (item[f.key] as unknown[]).length : item[f.key]));
  if (set.length === 0) return null;
  return (
    <dl className="flex flex-wrap gap-x-8 gap-y-3 border-b border-line px-5 py-4 text-sm">
      {set.map((f) => (
        <div key={f.key}>
          <dt className="text-soft">{f.label}</dt>
          <dd className="mt-1">{f.type === "check" ? "yes" : f.type === "list" ? <Words of={item[f.key]} /> : mono(item[f.key])}</dd>
        </div>
      ))}
    </dl>
  );
}

function Neighbors() {
  const live = useQuery({ queryKey: ["neighbors"], queryFn: () => take(client.GET("/status/routing")), refetchInterval: 5000, enabled: onFirewall });
  if (!live.error && !live.data?.length) return null;
  const protocol = { bgp: "BGP", ospf: "OSPF", ospfv3: "OSPFv3", isis: "IS-IS", rip: "RIP", ripng: "RIPng", bfd: "BFD" };
  return (
    <Panel title="Neighbors now">
      {live.error && <Notice tone="bad">{live.error.message}</Notice>}
      <Table head={["Neighbor", "Protocol", "State", "Up for", "Networks in / out", "Interface", "Table"]} empty="No neighbors.">
        {(live.data ?? []).map((n, i) => (
          <tr key={i}>
            <Cell>
              {mono(n.neighbor)}
              {n.description && <p className="text-xs text-soft">{n.description}</p>}
              {n.error && <p className="max-w-sm text-xs text-bad">{n.error}</p>}
            </Cell>
            <Cell>{protocol[n.protocol]}</Cell>
            <Cell>
              <Tag tone={n.up ? "good" : "bad"}>{n.state}</Tag>
            </Cell>
            <Cell className="whitespace-nowrap">{n.uptimeSeconds === undefined ? "—" : duration(n.uptimeSeconds)}</Cell>
            <Cell className="tabular-nums">{n.received === undefined ? "—" : `${n.received.toLocaleString()} / ${(n.sent ?? 0).toLocaleString()}`}</Cell>
            <Cell>{mono(n.interface)}</Cell>
            <Cell>{n.vrf ?? "main"}</Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

function Evpn() {
  const live = useQuery({ queryKey: ["evpn"], queryFn: () => take(client.GET("/status/evpn")), refetchInterval: 5000, enabled: onFirewall });
  if (!live.error && !live.data?.networks.length) return null;
  const devices = live.data?.devices ?? [];
  const hidden = (live.data?.totalDevices ?? 0) - devices.length;
  return (
    <Panel title="Networks shared with other sites (EVPN)">
      {live.error && <Notice tone="bad">{live.error.message}</Notice>}
      <Table head={["Network", "Interface", "Type", "State", "Far ends"]} empty="No networks.">
        {(live.data?.networks ?? []).map((n) => (
          <tr key={n.id}>
            <Cell>{mono(n.id)}</Cell>
            <Cell>{mono(n.interface)}</Cell>
            <Cell>{n.type === "bridged" ? <>stretches {mono(n.bridge)}</> : <>routes for {mono(n.vrf)}</>}</Cell>
            <Cell>
              <Tag tone={n.up ? "good" : "bad"}>{n.up ? "up" : "down"}</Tag>
            </Cell>
            <Cell>
              <Words of={n.farEnds} any="none yet" />
            </Cell>
          </tr>
        ))}
      </Table>
      {devices.length > 0 && (
        <div className="border-t border-line">
          <Table head={["Device", "Addresses", "Network", "Where"]} empty="No devices.">
            {devices.map((d) => (
              <tr key={`${d.id}/${d.mac}`}>
                <Cell>{mono(d.mac)}</Cell>
                <Cell>
                  <Words of={d.addresses} any="—" />
                </Cell>
                <Cell>{mono(d.id)}</Cell>
                <Cell>{d.farEnd ? mono(d.farEnd) : "here"}</Cell>
              </tr>
            ))}
          </Table>
        </div>
      )}
      {hidden > 0 && <p className="px-5 py-3 text-sm text-soft">{hidden.toLocaleString()} more devices are not shown.</p>}
    </Panel>
  );
}
