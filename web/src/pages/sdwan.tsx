import { useQuery } from "@tanstack/react-query";
import createClient from "openapi-fetch";
import { Download, Pencil, Plus, Trash2 } from "lucide-react";
import { useContext, useState } from "react";
import { createPortal } from "react-dom";
import { type Config, client, home, samePath, take, useDraft, useEdit, useEditWhole, useRename } from "../api";
import { type Column, Removal, Uses, Words } from "../collection";
import { Editor, type Field, type Item } from "../form";
import { Making, making } from "../making";
import type { components, paths } from "../schema";
import { scope } from "../scope";
import { offRow, setOff, Turn } from "../turn";
import { Button, Cell, IconButton, Notice, PageHead, Panel, Table, Tag } from "../ui";
import { descriptionField, disabledField, nameField, names } from "./collections";
import { mono } from "./live";
import { ofInterface } from "../networks";
import { fixedObjects, zoneOf } from "../objects";
import { serviceOptions } from "../services";

type Status = components["schemas"]["SdwanStatus"];
type Measure = components["schemas"]["SdwanMeasure"];

const of = (list: "qualities" | "sites") => (c: Config) => (c.sdwan?.[list] ?? []).map((i) => ({ value: i.name }));
/** A line shows the state of its interface. */
export const sdwanLines = making((c) => (c.sdwan?.lines ?? []).map((l) => ({ value: l.name, port: l.interface, zone: zoneOf(c, l.interface) })), "sdwan.lines");
export const sdwanQualities = making(of("qualities"), "sdwan.qualities");
export const sdwanHubs = (c: Config) => (c.sdwan?.sites ?? []).filter((s) => s.hub && s.name !== c.sdwan?.name).map((s) => ({ value: s.name }));

const described = (i: Item) => (
  <>
    <span className="font-medium">{String(i.name)}</span>
    {i.description ? <p className="text-xs text-soft">{String(i.description)}</p> : null}
  </>
);
const unit = (value: unknown, unit: string) => (value ? `${value} ${unit}` : "any");

type List = { key: "lines" | "qualities" | "sites"; title: string; about: string; noun: string; empty: string; columns: Column[]; fields: Field[] };

const lists: List[] = [
  {
    key: "lines",
    title: "Internet lines",
    about: "Lines of this firewall, measured all the time",
    noun: "line",
    empty: "No lines. Add each internet connection of this firewall.",
    columns: [
      { head: "Name", cell: described },
      { head: "Interface", cell: (i) => mono(i.interface) },
      { head: "Measured with", cell: (i) => <Words of={i.targets} any="nothing" /> },
      { head: "Number", cell: (i) => mono(i.number) },
      { head: "Share", cell: (i) => mono(i.weight ?? 1) },
    ],
    fields: [
      { ...nameField, placeholder: "fiber" },
      descriptionField,
      { key: "interface", label: "Interface", type: "choice", options: names("interfaces") },
      { key: "gateway", label: "Next router", net: { from: ofInterface }, options: fixedObjects, placeholder: "198.51.100.1", help: "Leave this empty for PPPoE and DHCP" },
      { key: "targets", label: "Measure with", type: "list", options: fixedObjects, placeholder: "9.9.9.9", help: "Addresses on the internet that answer ping. The line works while one of them answers. Two from different owners are best" },
      { key: "number", label: "Number for tunnels", type: "number", placeholder: "1", help: "From 1 to 4, the same as in the entry of this site below. Traffic between sites prefers the lowest. Not needed without other sites" },
      { key: "weight", label: "Share of the connections", type: "number", placeholder: "1", help: "Where connections are divided over lines, a line with 3 gets three times as many as one with 1" },
      disabledField,
    ],
  },
  {
    key: "qualities",
    title: "Quality",
    about: "What a kind of traffic needs. Policy routing in a policy uses these to choose a line",
    noun: "quality",
    empty: "No quality is asked for. Lines are used while they work at all.",
    columns: [
      { head: "Name", cell: described },
      { head: "Longest delay", cell: (i) => unit(i.latencyMs, "ms") },
      { head: "Largest variation", cell: (i) => unit(i.jitterMs, "ms") },
      { head: "Most loss", cell: (i) => unit(i.lossPercent, "%") },
    ],
    fields: [
      { ...nameField, placeholder: "voice" },
      descriptionField,
      { key: "latencyMs", label: "Longest delay there and back, in milliseconds", type: "number", placeholder: "Any", help: "Calls need about 150 or less" },
      { key: "jitterMs", label: "Largest variation of the delay, in milliseconds", type: "number", placeholder: "Any", help: "Calls need about 30 or less" },
      { key: "lossPercent", label: "Most packets that may get lost, in percent", type: "number", placeholder: "Any" },
    ],
  },
  {
    key: "sites",
    title: "Sites",
    about: "All your locations with a firewall, this one too. Enter the same list on every firewall",
    noun: "site",
    empty: "No sites. Add this firewall and the others to connect them.",
    columns: [
      { head: "Name", cell: (i, c) => <>{described(i)} {i.name === c.sdwan?.name && <Tag tone="good">this firewall</Tag>}</> },
      { head: "Role", cell: (i) => (i.hub ? `hub ${i.hub}` : i.direct ? "connects directly" : "through a hub") },
      { head: "Networks", cell: (i) => <Words of={i.networks} any="none" /> },
      { head: "Addresses of its lines", cell: (i) => <Words of={((i.lines as Item[] | undefined) ?? []).map((l) => `${l.number}: ${l.address || "no address"}`)} any="no lines" /> },
    ],
    fields: [
      { ...nameField, placeholder: "warehouse" },
      descriptionField,
      { key: "publicKey", label: "Public key", help: "This page shows it on the firewall of that site" },
      { key: "networks", label: "Networks others can reach there", net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "10.1.0.0/16" },
      { key: "hub", label: "Hub number", type: "number", placeholder: "Not a hub", help: "From 1 to 4. All sites connect to the hubs, which pass traffic on between them. The lowest number is preferred, the others take over" },
      { key: "direct", label: "Connect directly to other sites that allow it too", type: "check", show: (i) => !i.hub, help: "Otherwise traffic to them goes through a hub" },
      {
        key: "lines",
        label: "Internet lines there",
        type: "items",
        fields: [
          { key: "number", label: "Number", placeholder: "1" },
          { key: "address", label: "Name or address", options: fixedObjects, placeholder: "None of its own" },
        ],
        help: "Leave the address empty for a line that cannot be reached from the internet, such as 4G. Of two sites that connect, one needs an address",
      },
      disabledField,
    ],
  },
];

const settings: Field[] = [
  { key: "defaultLines", label: "Lines for all other traffic", type: "list", only: true, options: sdwanLines, help: "The first that works carries everything no policy route asks for, also of the firewall itself. Empty leaves the routes alone" },
  { key: "name", label: "Name of this firewall in the list of sites", options: of("sites"), help: "Leave this empty to use the lines only for the internet" },
  { key: "zone", label: "Zone of the tunnels", type: "choice", none: "None", options: names("zones"), show: (i) => !!i.name, help: "Policies from and to this zone decide what may pass between sites" },
  { key: "siteQuality", label: "Quality for traffic between sites", type: "choice", none: "Any line that works", options: sdwanQualities, show: (i) => !!i.name },
  { key: "port", label: "First UDP port for tunnels", type: "number", placeholder: "51900", show: (i) => !!i.name, help: "80 ports from here are used. The same on every firewall" },
  { key: "intervalMs", label: "Time between two measurements, in milliseconds", type: "number", placeholder: "500" },
  { key: "failures", label: "Lost measurements in a row until a line counts as down", type: "number", placeholder: "5" },
];

const acceleration: Field[] = [
  { key: "enabled", label: "Accelerate connections between sites", type: "check", help: "For TCP, on lines that are slow, long or lose packets. The firewall of the other site needs this too" },
  { key: "uncompressed", label: "Do not compress", type: "check", show: (i) => !!i.enabled, help: "Saves processor time on fast lines. Encrypted data is never compressed" },
  { key: "services", label: "Only these services", type: "list", only: true, options: serviceOptions, show: (i) => !!i.enabled, help: "Empty means all TCP connections" },
  { key: "exceptServices", label: "Services to leave alone", type: "list", only: true, options: serviceOptions, show: (i) => !!i.enabled },
  { key: "exceptAddresses", label: "Addresses to leave alone", type: "list", only: true, options: names("addresses"), show: (i) => !!i.enabled },
];

// What belongs to one firewall is not part of a shared configuration.
const shared = scope.kind === "shared";
const shownLists = lists.filter((l) => !shared || l.key !== "lines");
const shownSettings = settings.filter((f) => !shared || (f.key !== "defaultLines" && f.key !== "name")).map((f) => (shared ? { ...f, show: undefined } : f));

type Open = { title: string; list?: List; acceleration?: boolean; item: Item; old?: string };

/** The dialog that has the setting with this path in the settings of SD-WAN. */
function dialogOf(now: Item, [key, old]: string[]): Open | null {
  if (key === "acceleration") return { title: "Acceleration between sites", acceleration: true, item: (now.acceleration ?? {}) as Item };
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
      <PageHead title="SD-WAN" about="Use several internet lines as one, and connect your sites over whichever line works best. Policy routing in a policy says which traffic needs which quality.">
        <Button onClick={() => setOpen({ title: "SD-WAN settings", item: now })}>
          <Pencil size={16} /> Settings
        </Button>
      </PageHead>
      <div className="space-y-6">
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        {live.error && <Notice tone="bad">{live.error.message}</Notice>}
        {shownSettings.flatMap((f) => wrong([f.key]))}
        {live.data && <Now status={live.data} />}
        {shownLists.map((list) => (
          <Panel key={list.key}>
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4">
              <div>
                <h2 className="font-semibold">{list.title}</h2>
                <p className="text-sm text-soft">{list.about}</p>
              </div>
              <div className="flex flex-wrap items-start gap-2">
                {list.key === "sites" && shared && <Collect />}
                {list.key === "sites" && own && (
                  <Button onClick={() => setOpen({ title: "Add this firewall", list, item: ownSite() })}>
                    <Plus size={16} /> Add this firewall
                  </Button>
                )}
                <Button onClick={() => setOpen({ title: `Add ${list.noun}`, list, item: { name: "" } })}>
                  <Plus size={16} /> Add {list.noun}
                </Button>
              </div>
            </div>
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
        <Panel>
          <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
            <div>
              <h2 className="font-semibold">
                Acceleration {config.sdwan?.acceleration?.enabled ? <Tag tone="good">on</Tag> : <Tag>off</Tag>}
              </h2>
              <p className="text-sm text-soft">Makes connections between sites faster on lines that are slow, long or lose packets</p>
              {wrong(["acceleration"])}
            </div>
            <Button onClick={() => setOpen({ title: "Acceleration between sites", acceleration: true, item: (now.acceleration ?? {}) as Item })}>
              <Pencil size={16} /> Change
            </Button>
          </div>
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
    <div className="space-y-3 border-t border-line px-5 py-4 text-sm">
      {!s.running && <Notice tone="warn">It is not running. Connections pass without it.</Notice>}
      <p className="flex flex-wrap items-center gap-1.5">
        {s.sites.map((x) => (
          <Tag key={x.name} tone={x.ready ? "good" : "plain"}>
            {x.name}: {x.ready ? "takes part" : "off or not reachable"}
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
      <Button onClick={() => void collect()} disabled={busy} title="Adds missing firewalls and corrects the keys. The server gets the same list">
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
  up: { tone: "good", label: "works" },
  down: { tone: "bad", label: "down" },
  waiting: { tone: "plain", label: "measuring" },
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
        <Panel title="Measured now">
          <Table head={["Way", "Over", "State", "Delay", "Variation", "Loss"]} empty="Nothing is measured.">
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
        <Panel title="In use now">
          <Table head={["Traffic", "To", "Takes"]} empty="">
            {choices.map((c) => (
              <tr key={`${c.policyRoute} ${c.to}`}>
                <Cell>{c.policyRoute ? <>policy route {c.policyRoute}</> : "everything else"}</Cell>
                <Cell>{c.to}</Cell>
                <Cell>
                  <span className="flex flex-wrap items-center gap-1.5">
                    {c.ways.length ? c.ways.join(", ") : c.to === "internet" ? "the routing table" : <Tag tone="bad">not reachable</Tag>}
                    {c.ways.length > 0 && !c.goodEnough && <Tag tone="warn">worse than asked for</Tag>}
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
