import { useQuery } from "@tanstack/react-query";
import { Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { type Config, client, samePath, take, useDraft, useEdit } from "../api";
import { type Column, Words } from "../collection";
import { Editor, type Field, type Item } from "../form";
import type { components } from "../schema";
import { Button, Cell, IconButton, Notice, PageHead, Panel, Table, Tag } from "../ui";
import { descriptionField, nameField, names } from "./collections";
import { mono } from "./live";

type Status = components["schemas"]["SdwanStatus"];
type Measure = components["schemas"]["SdwanMeasure"];

const of = (list: "lines" | "qualities" | "sites") => (c: Config) => (c.sdwan?.[list] ?? []).map((i) => ({ value: i.name }));
export const sdwanLines = of("lines");
export const sdwanQualities = of("qualities");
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
      { key: "gateway", label: "Next router", placeholder: "198.51.100.1", help: "Leave this empty for PPPoE and DHCP" },
      { key: "targets", label: "Measure with", type: "list", placeholder: "9.9.9.9", help: "Addresses on the internet that answer ping. The line works while one of them answers. Two from different owners are best" },
      { key: "number", label: "Number for tunnels", type: "number", placeholder: "1", help: "From 1 to 4, the same as in the entry of this site below. Traffic between sites prefers the lowest. Not needed without other sites" },
      { key: "weight", label: "Share of the connections", type: "number", placeholder: "1", help: "Where connections are divided over lines, a line with 3 gets three times as many as one with 1" },
    ],
  },
  {
    key: "qualities",
    title: "Quality",
    about: "What a kind of traffic needs. Policy routes use these to choose a line",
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
      { key: "networks", label: "Networks others can reach there", type: "list", placeholder: "10.1.0.0/16" },
      { key: "hub", label: "Hub number", type: "number", placeholder: "Not a hub", help: "From 1 to 4. All sites connect to the hubs, which pass traffic on between them. The lowest number is preferred, the others take over" },
      { key: "direct", label: "Connect directly to other sites that allow it too", type: "check", show: (i) => !i.hub, help: "Otherwise traffic to them goes through a hub" },
      {
        key: "lines",
        label: "Internet lines there",
        type: "items",
        fields: [
          { key: "number", label: "Number", placeholder: "1" },
          { key: "address", label: "Name or address", placeholder: "None of its own" },
        ],
        help: "Leave the address empty for a line that cannot be reached from the internet, such as 4G. Of two sites that connect, one needs an address",
      },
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

type Open = { title: string; list?: List; item: Item; old?: string };

export function Sdwan() {
  const draft = useDraft();
  const edit = useEdit();
  const live = useQuery({ queryKey: ["sdwan"], queryFn: () => take(client.GET("/status/sdwan")), refetchInterval: 2000 });
  const [open, setOpen] = useState<Open | null>(null);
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
  const save = (item: Item) => {
    const { list, old } = open as Open;
    if (!list) return change((s) => settings.forEach((f) => void (s[f.key] = item[f.key])));
    return changeList(list, (l) => {
      const i = l.findIndex((x) => x.name === old);
      if (i < 0) l.push(item);
      else l[i] = item;
      return l;
    });
  };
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
  return (
    <>
      <PageHead title="SD-WAN" about="Use several internet lines as one, and connect your sites over whichever line works best. Policy routes decide which traffic needs which quality.">
        <Button onClick={() => setOpen({ title: "SD-WAN settings", item: now })}>
          <Pencil size={16} /> Settings
        </Button>
      </PageHead>
      <div className="space-y-6">
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        {live.error && <Notice tone="bad">{live.error.message}</Notice>}
        {settings.flatMap((f) => wrong([f.key]))}
        {live.data && <Now status={live.data} />}
        {lists.map((list) => (
          <Panel key={list.key}>
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4">
              <div>
                <h2 className="font-semibold">{list.title}</h2>
                <p className="text-sm text-soft">{list.about}</p>
              </div>
              <div className="flex flex-wrap gap-2">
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
                  <tr key={key}>
                    {list.columns.map((c, i) => (
                      <Cell key={c.head}>
                        {c.cell(item, config)}
                        {i === 0 && wrong([list.key, key])}
                      </Cell>
                    ))}
                    <Cell className="w-0 py-1">
                      <div className="flex justify-end">
                        <IconButton label={`Edit ${key}`} onClick={() => setOpen({ title: `Edit ${list.noun} ${key}`, list, item, old: key })}>
                          <Pencil size={16} />
                        </IconButton>
                        <IconButton label={`Delete ${key}`} disabled={edit.isPending} onClick={() => void changeList(list, (l) => l.filter((x) => x.name !== key)).catch(() => {})}>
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
      </div>
      {open && (
        <Editor
          title={open.title}
          fields={open.list?.fields ?? settings}
          initial={open.item}
          config={config}
          problems={problems}
          path={open.list ? (open.old === undefined ? [] : ["sdwan", open.list.key, open.old]) : ["sdwan"]}
          keyField={open.list && "name"}
          taken={open.list && itemsOf(open.list).map((x) => String(x.name)).filter((k) => k !== open.old)}
          onClose={() => setOpen(null)}
          onSave={save}
        />
      )}
    </>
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
