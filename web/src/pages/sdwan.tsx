import { useQuery } from "@tanstack/react-query";
import createClient from "openapi-fetch";
import { Download, Pencil, Plus, Trash2 } from "lucide-react";
import { useContext, useState } from "react";
import { createPortal } from "react-dom";
import { Link } from "react-router";
import { type Config, client, home, samePath, take, useDraft, useEdit, useEditWhole, useRename } from "../api";
import { type Column, Removal, Uses, Words } from "../collection";
import { Editor, type Field, type Item } from "../form";
import { Making, making } from "../making";
import type { components, paths } from "../schema";
import { scope } from "../scope";
import { offRow, setOff, Turn } from "../turn";
import { Button, Cell, IconButton, Notice, PageHead, Panel, Table, Tag } from "../ui";
import { addressObjects, descriptionField, disabledField, nameField, names, tagOptions } from "./collections";
import { mono } from "./live";
import { ofInterface } from "../networks";
import { fixedObjects, zoneOf } from "../objects";
import { serviceOptions } from "../services";
import type { About } from "../help";
import { texts } from "../texts/sdwan";

type Status = components["schemas"]["SdwanStatus"];
type Measure = components["schemas"]["SdwanMeasure"];

const of = (list: "qualities" | "sites") => (c: Config) => (c.sdwan?.[list] ?? []).map((i) => ({ value: i.name }));
/** A line shows the state of its interface. */
export const sdwanLines = making((c) => (c.sdwan?.lines ?? []).map((l) => ({ value: l.name, port: l.interface, zone: zoneOf(c, l.interface) })), "sdwan.lines");
export const sdwanQualities = making(of("qualities"), "sdwan.qualities");
export const sdwanHubs = (c: Config) => (c.sdwan?.sites ?? []).filter((s) => s.hub && s.name !== c.sdwan?.name).map((s) => ({ value: s.name }));

export const bandwidths = making((c) => (c.bandwidths ?? []).map((b) => ({ value: b.name })), "bandwidths");
export const prefer = {
  order: "priority order",
  latency: "lowest latency",
  jitter: "lowest jitter",
  loss: "lowest packet loss",
  share: "weighted load balancing",
};
const preferOptions = () => Object.entries(prefer).filter(([value]) => value !== "order").map(([value, label]) => ({ value, label }));

const described = (i: Item) => (
  <>
    <span className="font-medium">{String(i.name)}</span>
    {i.description ? <p className="text-xs text-soft">{String(i.description)}</p> : null}
  </>
);
const unit = (value: unknown, unit: string) => (value ? `${value} ${unit}` : "any");

/** Names of entries that are defined on another page, as links to them. */
const Linked = ({ page, list, of }: { page: string; list: string; of: unknown }) => {
  const names = (of as string[] | undefined) ?? [];
  return names.length ? <>{names.map((n, k) => <span key={n}>{k > 0 && ", "}<Link className="text-link" to={`${page}?${new URLSearchParams({ open: `${list}:${n}` })}`}>{n}</Link></span>)}</> : <span className="text-soft">none</span>;
};

type List = { key: "lines" | "qualities" | "steering" | "sites"; title: string; about: About; noun: string; empty: string; columns: Column[]; fields: Field[] };

const lists: List[] = [
  {
    key: "lines",
    title: "WAN links",
    about: texts.wanLinks,
    noun: "WAN link",
    empty: "No WAN links configured.",
    columns: [
      { head: "Name", cell: described },
      { head: "Interface", cell: (i) => mono(i.interface) },
      { head: "Probe target", cell: (i) => <Words of={i.targets} any="nothing" /> },
      { head: "Link ID", cell: (i) => mono(i.number) },
      { head: "Weight", cell: (i) => mono(i.weight ?? 1) },
    ],
    fields: [
      { ...nameField, placeholder: "fiber" },
      descriptionField,
      { key: "interface", label: "Interface", help: texts.interface, type: "choice", options: names("interfaces") },
      { key: "gateway", label: "Gateway", net: { from: ofInterface }, options: fixedObjects, placeholder: "198.51.100.1", help: texts.gateway },
      { key: "targets", label: "Probe targets", type: "list", options: fixedObjects, placeholder: "9.9.9.9", help: texts.targets },
      { key: "number", label: "Link ID", type: "number", placeholder: "1", help: texts.number },
      { key: "weight", label: "Weight", type: "number", placeholder: "1", help: texts.weight },
      disabledField,
    ],
  },
  {
    key: "qualities",
    title: "SLA profiles",
    about: texts.slaProfiles,
    noun: "SLA profile",
    empty: "No SLA profiles configured.",
    columns: [
      { head: "Name", cell: described },
      { head: "Max latency", cell: (i) => unit(i.latencyMs, "ms") },
      { head: "Max jitter", cell: (i) => unit(i.jitterMs, "ms") },
      { head: "Max loss", cell: (i) => unit(i.lossPercent, "%") },
    ],
    fields: [
      { ...nameField, placeholder: "voice" },
      descriptionField,
      { key: "latencyMs", label: "Maximum latency, RTT (ms)", type: "number", placeholder: "Any", help: texts.latencyMs },
      { key: "jitterMs", label: "Maximum jitter (ms)", type: "number", placeholder: "Any", help: texts.jitterMs },
      { key: "lossPercent", label: "Maximum packet loss (%)", help: texts.lossPercent, type: "number", placeholder: "Any" },
    ],
  },
  {
    key: "steering",
    title: "Steering rules",
    about: texts.steering,
    noun: "steering rule",
    empty: "No steering rules configured.",
    columns: [
      { head: "Name", cell: described },
      { head: "Traffic tags", cell: (i) => <Linked page="/tags" list="tags" of={i.tags} /> },
      { head: "Traffic shapers", cell: (i) => <Linked page="/shaping" list="bandwidths" of={i.bandwidths} /> },
      { head: "WAN links", cell: (i) => <>{((i.lines as string[] | undefined) ?? []).length || !i.site ? <Words of={i.lines} any="none" /> : "all"}{i.site ? `, through hub ${i.site}` : ""}</> },
      { head: "Strategy", cell: (i) => prefer[(i.prefer as keyof typeof prefer) || "order"] },
      { head: "SLA profile", cell: (i) => (i.quality ? String(i.quality) : "none") },
    ],
    fields: [
      { ...nameField, placeholder: "voice" },
      descriptionField,
      { key: "tags", label: "Traffic tags", type: "list", only: true, options: tagOptions, help: texts.steeringTags },
      { key: "bandwidths", label: "Traffic shapers", type: "list", only: true, options: bandwidths, help: texts.steeringBandwidths },
      { key: "lines", label: "WAN links", type: "list", only: true, options: sdwanLines, help: texts.steeringLines },
      { key: "prefer", label: "Link selection strategy", type: "choice", none: prefer.order, options: preferOptions, help: texts.steeringPrefer },
      { key: "quality", label: "SLA profile", type: "choice", none: "No SLA", options: sdwanQualities, help: texts.steeringQuality },
      { key: "site", label: "SD-WAN hub", type: "choice", none: "None (direct)", options: sdwanHubs, help: texts.steeringSite },
      { key: "strict", label: "Drop if path is down (no fallback)", type: "check", help: texts.steeringStrict },
      disabledField,
    ],
  },
  {
    key: "sites",
    title: "Sites",
    about: texts.sites,
    noun: "site",
    empty: "No sites configured.",
    columns: [
      { head: "Name", cell: (i, c) => <>{described(i)} {i.name === c.sdwan?.name && <Tag tone="good">this firewall</Tag>}</> },
      { head: "Role", cell: (i) => (i.hub ? `hub ${i.hub}` : i.direct ? "direct tunnels (ADVPN)" : "through a hub") },
      { head: "Networks", cell: (i) => <Words of={i.networks} any="none" /> },
      { head: "WAN endpoints", cell: (i) => <Words of={((i.lines as Item[] | undefined) ?? []).map((l) => `${l.number}: ${l.address || "no address"}`)} any="no endpoints" /> },
    ],
    fields: [
      { ...nameField, placeholder: "warehouse" },
      descriptionField,
      { key: "publicKey", label: "Public key", help: texts.publicKey },
      { key: "networks", label: "Advertised networks", help: texts.networks, net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "10.1.0.0/16" },
      { key: "hub", label: "Hub priority", type: "number", placeholder: "Not a hub", help: texts.hub },
      { key: "direct", label: "Direct spoke-to-spoke tunnels", type: "check", show: (i) => !i.hub, help: texts.direct },
      {
        key: "lines",
        label: "WAN endpoints",
        type: "items",
        fields: [
          { key: "number", label: "Link ID", help: texts.number2, placeholder: "1" },
          { key: "address", label: "Public endpoint (hostname or IP)", help: texts.address, options: fixedObjects, placeholder: "None of its own" },
        ],
        help: texts.lines,
      },
      disabledField,
    ],
  },
];

const settings: Field[] = [
  { key: "defaultLines", label: "Default WAN links", type: "list", only: true, options: sdwanLines, help: texts.defaultLines },
  { key: "name", label: "Local site", options: of("sites"), help: texts.name },
  { key: "zone", label: "Tunnel zone", type: "choice", none: "None", options: names("zones"), show: (i) => !!i.name, help: texts.zone },
  { key: "siteQuality", label: "SLA profile for site-to-site traffic", help: texts.siteQuality, type: "choice", none: "No SLA, any link up", options: sdwanQualities, show: (i) => !!i.name },
  { key: "hideDscp", label: "Suppress DSCP on the outer header", type: "check", show: (i) => !!i.name, help: texts.hideDscp },
  { key: "port", label: "Base UDP port", type: "number", placeholder: "51900", show: (i) => !!i.name, help: texts.port },
  { key: "intervalMs", label: "Probe interval (ms)", help: texts.intervalMs, type: "number", placeholder: "500" },
  { key: "failures", label: "Failure threshold (probes)", help: texts.failures, type: "number", placeholder: "5" },
];

const acceleration: Field[] = [
  { key: "enabled", label: "WAN optimization", type: "check", help: texts.enabled },
  { key: "uncompressed", label: "Disable compression", type: "check", show: (i) => !!i.enabled, help: texts.uncompressed },
  { key: "services", label: "Services", type: "list", only: true, options: serviceOptions, show: (i) => !!i.enabled, help: texts.services },
  { key: "exceptServices", label: "Excluded services", help: texts.exceptServices, type: "list", only: true, options: serviceOptions, show: (i) => !!i.enabled },
  { key: "exceptAddresses", label: "Excluded addresses", help: texts.exceptAddresses, type: "list", only: true, options: addressObjects, show: (i) => !!i.enabled },
];

// What belongs to one firewall is not part of a shared configuration.
const shared = scope.kind === "shared";
const shownLists = lists.filter((l) => !shared || l.key !== "lines");
const shownSettings = settings.filter((f) => !shared || (f.key !== "defaultLines" && f.key !== "name")).map((f) => (shared ? { ...f, show: undefined } : f));

type Open = { title: string; list?: List; acceleration?: boolean; item: Item; old?: string };

/** The dialog that has the setting with this path in the settings of SD-WAN. */
function dialogOf(now: Item, [key, old]: string[]): Open | null {
  if (key === "acceleration") return { title: "WAN optimization", acceleration: true, item: (now.acceleration ?? {}) as Item };
  const list = shownLists.find((l) => l.key === key);
  if (!list) return { title: "SD-WAN settings", item: now };
  const item = (now[list.key] as Item[] | undefined)?.find((x) => x.name === old);
  return item ? { title: `Edit ${list.noun} ${old}`, list, item, old } : null;
}

export function Sdwan() {
  const draft = useDraft();
  const edit = useEdit();
  const live = useQuery({ queryKey: ["sdwan"], queryFn: () => take(client.GET("/status/sdwan")), refetchInterval: 2000, enabled: !shared });
  const rename = useRename();
  const asked = useContext(Making);
  const [open, setOpen] = useState<Open | null>(() => (asked?.at && draft.data ? dialogOf((draft.data.config.sdwan ?? {}) as Item, asked.at) : null));
  const [leaving, setLeaving] = useState<{ list: List; name: string } | null>(null);
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config, problems } = draft.data;
  const now = (config.sdwan ?? {}) as Item;
  const itemsOf = (list: List) => (now[list.key] as Item[] | undefined) ?? [];
  const change = (f: (s: Item) => void) =>
    edit.mutateAsync((c) => {
      const s = { ...((c.sdwan as Item | undefined) ?? {}) };
      f(s);
      for (const k of Object.keys(s)) if (s[k] === "" || s[k] === undefined || (Array.isArray(s[k]) && !(s[k] as unknown[]).length)) delete s[k];
      c.sdwan = Object.keys(s).length ? (s as Config["sdwan"]) : undefined;
    });
  const changeList = (list: List, f: (l: Item[]) => Item[]) => change((s) => void (s[list.key] = f([...((s[list.key] as Item[]) ?? [])])));
  const save = async (item: Item) => {
    const { list, old } = open as Open;
    if (open?.acceleration)
      return change((s) => {
        const a = Object.fromEntries(Object.entries(item).filter(([, v]) => v !== undefined && v !== "" && !(Array.isArray(v) && !v.length)));
        s.acceleration = Object.keys(a).length ? a : undefined;
      });
    if (!list) return change((s) => shownSettings.forEach((f) => void (s[f.key] = item[f.key])));
    await changeList(list, (l) => {
      const i = l.findIndex((x) => x.name === old);
      if (i < 0) l.push(item);
      else l[i] = { ...item, name: old };
      return l;
    });
    if (old !== undefined && item.name !== old) await rename.mutateAsync({ collection: `sdwan.${list.key}`, from: old, to: String(item.name) });
  };
  // A menu of another page asks for a new entry.
  const wanted = asked && !asked.at && lists.find((l) => `sdwan.${l.key}` === asked.kind);
  if (asked && !asked.at)
    return wanted
      ? createPortal(
          <Editor
            title={`Add ${wanted.noun}`}
            fields={wanted.fields}
            initial={{ name: "" }}
            config={config}
            keyField="name"
            of={`sdwan.${wanted.key}`}
            taken={itemsOf(wanted).map((x) => String(x.name))}
            onClose={() => asked.onDone()}
            onSave={async (item) => {
              await changeList(wanted, (l) => [...l, item]);
              asked.onDone(String(item.name));
            }}
          />,
          document.body,
        )
      : null;
  const wrong = (path: string[]) =>
    problems
      .filter((p) => samePath(p.path, ["sdwan", ...path]))
      .map((p) => (
        <p key={p.path.join("/") + p.message} className="mt-1 max-w-sm text-xs text-bad">
          {p.message}
        </p>
      ));
  // This firewall knows its own entry best.
  const self = config.sdwan?.name;
  const defaults = config.sdwan?.defaultLines ?? [];
  const own = self && !config.sdwan?.sites?.some((s) => s.name === self);
  const ownSite = (): Item => ({
    name: self,
    publicKey: live.data?.publicKey ?? "",
    networks: [],
    lines: (config.sdwan?.lines ?? []).filter((l) => l.number).map((l) => ({ number: String(l.number), address: "" })),
  });
  const close = () => (asked ? asked.onDone() : setOpen(null));
  const dialogs = (
    <>
      {open && (
        <Editor
          title={open.title}
          fields={open.acceleration ? acceleration : (open.list?.fields ?? shownSettings)}
          initial={open.item}
          config={config}
          problems={problems}
          path={open.list ? (open.old === undefined ? [] : ["sdwan", open.list.key, open.old]) : open.acceleration ? ["sdwan", "acceleration"] : ["sdwan"]}
          keyField={open.list && "name"}
          of={open.list && `sdwan.${open.list.key}`}
          taken={open.list && itemsOf(open.list).map((x) => String(x.name)).filter((k) => k !== open.old)}
          onClose={close}
          onDelete={asked && open.list ? () => setLeaving({ list: open.list!, name: open.old! }) : undefined}
          onSave={save}
        >
          {open.list && open.old !== undefined && <Uses collection={`sdwan.${open.list.key}`} name={open.old} />}
        </Editor>
      )}
      {leaving && (
        <Removal
          collection={`sdwan.${leaving.list.key}`}
          name={leaving.name}
          noun={leaving.list.noun}
          onClose={() => setLeaving(null)}
          onReplaced={() => asked?.onDone()}
          onRemove={() => changeList(leaving.list, (l) => l.filter((x) => x.name !== leaving.name)).then(() => asked?.onDone())}
        />
      )}
    </>
  );
  if (asked) return createPortal(dialogs, document.body);
  return (
    <>
      <PageHead title="SD-WAN" about={texts.sdWan} />
      <div className="space-y-4">
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        {live.error && <Notice tone="bad">{live.error.message}</Notice>}
        {shownSettings.flatMap((f) => wrong([f.key]))}
        {live.data && <Now status={live.data} />}
        {shownLists.map((list) => (
          <Panel
            key={list.key}
            title={list.title}
            about={list.about}
            actions={
              <>
                {list.key === "sites" && shared && <Collect />}
                {list.key === "sites" && own && (
                  <Button onClick={() => setOpen({ title: "Add this firewall", list, item: ownSite() })}>
                    <Plus size={16} /> Add this firewall
                  </Button>
                )}
                <Button onClick={() => setOpen({ title: `Add ${list.noun}`, list, item: { name: "" } })}>
                  <Plus size={16} /> Add {list.noun}
                </Button>
              </>
            }
          >
            <Table head={[...list.columns.map((c) => c.head), ""]} empty={list.empty}>
              {itemsOf(list).map((item) => {
                const key = String(item.name);
                return (
                  <tr key={key} className={offRow(item.disabled)}>
                    {list.columns.map((c, i) => (
                      <Cell key={c.head}>
                        {i === 0 && list.fields.some((f) => f.key === "disabled") ? (
                          <Turn name={key} off={!!item.disabled} path={["sdwan", list.key, key]} disabled={edit.isPending} onTurn={(off) => void changeList(list, (l) => (l.filter((x) => x.name === key).forEach((x) => setOff(x, off)), l)).catch(() => {})}>
                            {c.cell(item, config)}
                          </Turn>
                        ) : (
                          c.cell(item, config)
                        )}
                        {i === 0 && wrong([list.key, key])}
                      </Cell>
                    ))}
                    <Cell className="w-0 py-1">
                      <div className="flex justify-end">
                        <IconButton label={`Edit ${key}`} onClick={() => setOpen({ title: `Edit ${list.noun} ${key}`, list, item, old: key })}>
                          <Pencil size={16} />
                        </IconButton>
                        <IconButton label={`Delete ${key}`} disabled={edit.isPending} onClick={() => setLeaving({ list, name: key })}>
                          <Trash2 size={16} />
                        </IconButton>
                      </div>
                    </Cell>
                  </tr>
                );
              })}
            </Table>
          </Panel>
        ))}
        <Panel
          title="General"
          about={texts.general}
          state={
            <>
              {defaults.length > 0 && <Tag>default: {defaults.join(", ")}</Tag>}
              {self && <Tag>local site: {self}</Tag>}
            </>
          }
          actions={
            <Button onClick={() => setOpen({ title: "SD-WAN settings", item: now })}>
              <Pencil size={16} /> Change
            </Button>
          }
        />
        <Panel
          title="WAN optimization"
          state={config.sdwan?.acceleration?.enabled ? <Tag tone="good">on</Tag> : <Tag>off</Tag>}
          about={texts.wanOptimization}
          actions={
            <Button onClick={() => setOpen({ title: "WAN optimization", acceleration: true, item: (now.acceleration ?? {}) as Item })}>
              <Pencil size={16} /> Change
            </Button>
          }
        >
          {wrong(["acceleration"]).map((p) => <div key={p.key} className="px-4 pb-2">{p}</div>)}
          {!shared && <Accelerated />}
        </Panel>
      </div>
      {dialogs}
    </>
  );
}

const amount = (bytes: number) => (bytes < 1e9 ? `${(bytes / 1e6).toFixed(1)} MB` : `${(bytes / 1e9).toFixed(1)} GB`);

/** What is accelerated now. It follows the committed settings, not the draft. */
function Accelerated() {
  const live = useQuery({ queryKey: ["acceleration"], queryFn: () => take(client.GET("/status/acceleration")), refetchInterval: 2000 });
  const s = live.data;
  if (!s?.enabled || s.reserve) return null;
  return (
    <div className="space-y-3 border-t border-line px-4 py-4 text-sm">
      {!s.running && <Notice tone="warn">It is not running. Connections pass without it.</Notice>}
      <p className="flex flex-wrap items-center gap-1.5">
        {s.sites.map((x) => (
          <Tag key={x.name} tone={x.ready ? "good" : "plain"}>
            {x.name}: {x.ready ? "active" : "off or not reachable"}
          </Tag>
        ))}
      </p>
      {s.running && (
        <p className="text-soft tabular-nums">
          {s.connections} connections open. Sent {amount(s.sent.bytes)} as {amount(s.sent.onLine)} on the line, received {amount(s.received.bytes)} as {amount(s.received.onLine)}.
        </p>
      )}
    </div>
  );
}

type Site = components["schemas"]["SdwanSite"];

const numbers = (address: string) => address.split(".").map(Number);
const isPrivate = (address: string) => {
  const [a = 0, b = 0] = numbers(address);
  return a === 10 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b < 128) || a === 169;
};

/** The IPv4 network of an address such as 10.1.0.1/24. */
function network(address: string) {
  const [ip = "", length = "32"] = address.split("/");
  const n = numbers(ip).map((v, i) => v & (0xff00 >> Math.min(8, Math.max(0, Number(length) - 8 * i))) & 0xff);
  return `${n.join(".")}/${length}`;
}

/** The entry of a firewall in the list of sites, as far as it can be known. */
async function describe(api: typeof home): Promise<Site | null> {
  const [status, config] = await Promise.all([take(api.GET("/status/sdwan")), take(api.GET("/config/running"))]);
  const own = config.sdwan;
  if (!own?.name || !status.publicKey) return null;
  const lines = (own.lines ?? []).filter((l) => l.number);
  const fixed = (name: string) => (config.interfaces.find((i) => i.name === name)?.addresses ?? []).filter((a) => /^[\d.]+\//.test(a));
  const ways = new Set([...(own.lines ?? []).map((l) => l.interface)]);
  return {
    name: own.name,
    publicKey: status.publicKey,
    networks: [...new Set(config.interfaces.filter((i) => !ways.has(i.name)).flatMap((i) => fixed(i.name)).filter((a) => isPrivate(a)).map(network))],
    lines: lines.map((l) => ({ number: String(l.number), address: fixed(l.interface).map((a) => a.split("/")[0] ?? "").find((a) => !isPrivate(a)) ?? "" })),
  };
}

/** Fills the list of sites from the firewalls that this server manages. */
function Collect() {
  const edit = useEditWhole();
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const collect = async () => {
    setBusy(true);
    setNote("");
    try {
      const { firewalls } = await take(home.GET("/status/central"));
      const from = [
        { name: "this server", api: home, connected: true },
        ...(firewalls ?? []).map((f) => ({ name: f.name, connected: f.connected, api: createClient<paths>({ baseUrl: `/api/v1/central/firewalls/${encodeURIComponent(f.name)}/api` }) })),
      ];
      const found = await Promise.all(from.map((f) => (f.connected ? describe(f.api).catch(() => null) : null)));
      const missing = from.filter((_, i) => !found[i]).map((f) => f.name);
      await edit.mutateAsync((c) => {
        const target = c.central?.shared?.find((s) => scope.kind === "shared" && s.name === scope.name)?.config;
        if (!target) throw new Error("Somebody deleted this shared configuration.");
        const before = target.sdwan?.sites ?? [];
        const sites = [...before, ...(c.sdwan?.sites ?? []).filter((s) => !before.some((b) => b.name === s.name))];
        for (const site of found) {
          if (!site) continue;
          const i = sites.findIndex((s) => s.name === site.name);
          // What was entered by hand stays. Only the key must be the right one.
          if (i < 0) sites.push(site);
          else sites[i] = { ...sites[i], name: site.name, publicKey: site.publicKey };
        }
        target.sdwan = { ...target.sdwan, sites };
        // The server does not follow its own shared configurations.
        if (c.sdwan?.name) c.sdwan = { ...c.sdwan, sites: structuredClone(sites) };
      });
      setNote(missing.length ? `Left out, because they are offline or have no name in their SD-WAN settings: ${missing.join(", ")}` : "All firewalls are in the list.");
    } catch (e) {
      setNote((e as Error).message);
    }
    setBusy(false);
  };
  return (
    <div>
      <Button onClick={() => void collect()} disabled={busy} title="Adds missing sites and updates public keys, also on the central server">
        <Download size={16} /> Collect from the firewalls
      </Button>
      {note && (
        <p role="status" className="mt-2 max-w-sm text-xs text-soft">
          {note}
        </p>
      )}
    </div>
  );
}

const states = {
  up: { tone: "good", label: "up" },
  down: { tone: "bad", label: "down" },
  waiting: { tone: "plain", label: "probing" },
  unmeasured: { tone: "plain", label: "not measured" },
} as const;

const figure = (v: number | undefined, unit: string) => (v === undefined ? "—" : `${v < 10 ? v.toFixed(1) : Math.round(v)} ${unit}`);

function Measured({ of }: { of: Measure }) {
  const s = states[of.state];
  return (
    <>
      <Cell>
        <Tag tone={s.tone}>{s.label}</Tag>
      </Cell>
      <Cell className="whitespace-nowrap tabular-nums">{figure(of.latencyMs, "ms")}</Cell>
      <Cell className="whitespace-nowrap tabular-nums">{figure(of.jitterMs, "ms")}</Cell>
      <Cell className="whitespace-nowrap tabular-nums">{figure(of.lossPercent, "%")}</Cell>
    </>
  );
}

/** What is measured and used now. It follows the committed settings, not the draft. */
function Now({ status }: { status: Status }) {
  const { lines, tunnels, choices, publicKey, error } = status;
  return (
    <>
      {error && <Notice tone="bad">{error}</Notice>}
      {lines.length + tunnels.length > 0 && (
        <Panel title="SLA measurements">
          <Table head={["Path", "Link", "State", "Latency", "Jitter", "Loss"]} empty="Nothing is measured.">
            {[
              ...lines.map((l) => (
                <tr key={`line ${l.name}`}>
                  <Cell>internet</Cell>
                  <Cell>{l.name}</Cell>
                  <Measured of={l.measure} />
                </tr>
              )),
              ...tunnels.map((t) => (
                <tr key={t.interface}>
                  <Cell>{t.site}</Cell>
                  <Cell>
                    {t.line} to its line {t.remoteLine}
                    <p className="text-xs text-soft">{mono(t.interface)}</p>
                  </Cell>
                  <Measured of={t.measure} />
                </tr>
              )),
            ]}
          </Table>
        </Panel>
      )}
      {choices.length > 0 && (
        <Panel title="Active paths">
          <Table head={["Traffic", "To", "Takes"]} empty="">
            {choices.map((c) => (
              <tr key={`${c.policyRoute} ${c.steering} ${c.to}`}>
                <Cell>{c.steering ? <>steering rule {c.steering}{c.policyRoute && `, policy ${c.policyRoute}`}</> : c.policyRoute ? <>policy {c.policyRoute}</> : "everything else"}</Cell>
                <Cell>{c.to}</Cell>
                <Cell>
                  <span className="flex flex-wrap items-center gap-1.5">
                    {c.ways.length ? c.ways.join(", ") : c.to === "internet" ? "the routing table" : <Tag tone="bad">unreachable</Tag>}
                    {c.ways.length > 0 && !c.goodEnough && <Tag tone="warn">SLA violated</Tag>}
                  </span>
                </Cell>
              </tr>
            ))}
          </Table>
        </Panel>
      )}
      {publicKey && (
        <p className="text-sm text-soft">
          Public key of this firewall, for the list of sites: <span className="font-mono break-all text-ink select-all">{publicKey}</span>
        </p>
      )}
    </>
  );
}
