import { useQuery } from "@tanstack/react-query";
import { Pencil, Plus, Trash2 } from "lucide-react";
import { useId, useState } from "react";
import { type Config, client, drop, samePath, take, useDraft, useEdit, useRights } from "../api";
import { choices, Editor, type Field, Input, type Item, PartOf, same } from "../form";
import { Lines, wholeLine } from "../lines";
import { scope } from "../scope";
import { offRow, setOff, Turn } from "../turn";
import { Button, Cell, IconButton, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { addressObjects, descriptionField, disabledField, nameField, names, offField } from "./collections";
import { DnsTracing } from "./dns";
import { fixedObjects } from "../objects";
import { texts } from "../texts/telemetry";

type Telemetry = NonNullable<Config["telemetry"]>;
type List = "logServers" | "flowCollectors";

const is = (key: string, ...values: string[]) => (i: Item) => values.includes(String(i[key]));
const on = (i: Item) => i.enabled === true;
const kinds = choices("policy", "ips", "threat", "web", "malware", "system", "audit", "connection");

const lists: Record<List, { noun: string; type: "log-server" | "flow-collector"; fresh: Item; fields: Field[] }> = {
  logServers: {
    noun: "log server",
    type: "log-server",
    fresh: { name: "", host: "", protocol: "tls" },
    fields: [
      nameField,
      descriptionField,
      { key: "host", label: "Server", net: {}, options: fixedObjects, placeholder: "logs.example.com", help: texts.host },
      {
        key: "protocol",
        label: "Transport", help: texts.protocol,
        type: "choice",
        options: () => [
          { value: "tls", label: "TLS" },
          { value: "tcp", label: "TCP" },
          { value: "udp", label: "UDP" },
        ],
      },
      {
        key: "format",
        label: "Format",
        type: "choice",
        none: "Syslog (key=value)",
        options: () => [
          { value: "splunk", label: "Splunk CIM" },
          { value: "cef", label: "CEF (Microsoft Sentinel, ArcSight)" },
          { value: "ecs", label: "ECS (Elastic)" },
          { value: "leef", label: "LEEF (IBM QRadar)" },
          { value: "ocsf", label: "OCSF (Amazon Security Lake)" },
        ],
        help: texts.format,
      },
      { key: "port", label: "Port", type: "number", help: texts.port },
      { key: "certificate", label: "CA certificate", show: is("protocol", "tls"), help: texts.certificate },
      { key: "kinds", label: "Log types", type: "list", only: true, options: kinds, help: texts.kinds },
      {
        key: "header",
        label: "Header", help: texts.header,
        type: "choice",
        none: "Default for the format",
        more: true,
        options: () => [
          { value: "rfc5424", label: "RFC 5424" },
          { value: "rfc3164", label: "RFC 3164 (BSD)" },
          { value: "none", label: "None" },
        ],
      },
      {
        key: "framing",
        label: "Framing", help: texts.framing,
        type: "choice",
        none: "Default for the format",
        more: true,
        show: is("protocol", "tls", "tcp"),
        options: () => [
          { value: "line", label: "Newline (LF)" },
          { value: "length", label: "Octet counting (RFC 5425)" },
        ],
      },
      disabledField,
    ],
  },
  flowCollectors: {
    noun: "flow collector",
    type: "flow-collector",
    fresh: { name: "", host: "" },
    fields: [
      nameField,
      descriptionField,
      { key: "host", label: "Collector", net: {}, options: fixedObjects, placeholder: "flows.example.com", help: texts.host2 },
      { key: "port", label: "UDP port", help: texts.port2, type: "number", placeholder: "4739" },
      disabledField,
    ],
  },
};

const openTelemetry: Field[] = [
  { key: "enabled", label: "OTLP export", help: texts.enabled, type: "check" },
  { key: "url", label: "Endpoint", placeholder: "https://collector.example.com:4318", show: on, help: texts.url },
  { key: "authorization", label: "Authorization header", type: "password", show: on, help: texts.authorization },
  { key: "certificate", label: "CA certificate", show: on, help: texts.certificate2 },
  { key: "intervalSeconds", label: "Export interval (seconds)", help: texts.intervalSeconds, type: "number", placeholder: "60", show: on },
  { key: "noMetrics", label: "Do not export metrics", help: texts.noMetrics, type: "check", show: on },
  { key: "logs", label: "Log types", type: "list", only: true, options: kinds, show: on, help: texts.logs },
];

const snmp: Field[] = [
  { key: "enabled", label: "SNMP agent", type: "check", help: texts.enabled2 },
  { key: "zones", label: "Allowed source zones", help: texts.zones, type: "list", only: true, options: names("zones"), show: on },
  { key: "sources", label: "Allowed source addresses", type: "list", only: true, options: addressObjects, show: on, help: texts.sources },
  {
    key: "users",
    label: "SNMPv3 users",
    type: "items",
    of: "telemetry.snmp.users",
    show: on,
    help: texts.users,
    fields: [
      { key: "name", label: "Name", help: texts.name },
      { key: "password", label: "Password", help: texts.password, type: "password" },
      { key: "encryptionPassword", label: "Privacy password", help: texts.encryptionPassword, type: "password" },
      offField,
    ],
  },
  { key: "community", label: "SNMPv2c community", type: "password", show: on, help: texts.community },
  { key: "location", label: "Location", help: texts.location, show: on },
  { key: "contact", label: "Contact", help: texts.contact, show: on },
];

/** Leaves out what is empty, also in entries of a list. */
const clean = (v: Item): Item =>
  Object.fromEntries(Object.entries(v).filter(([, x]) => x !== "" && x !== undefined).map(([k, x]) => [k, Array.isArray(x) ? x.map((e) => (typeof e === "object" ? { ...clean(e as Item), name: (e as Item).name } : e)) : x]));

function Settings({ name, title, fields, config }: { name: "openTelemetry" | "snmp"; title: string; fields: Field[]; config: Config }) {
  const draft = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const [item, setItem] = useState<Item | null>(null);
  const saved = (config.telemetry?.[name] ?? {}) as Item;
  const now = item ?? saved;
  const own = (draft.data?.problems ?? []).filter((p) => samePath(p.path, ["telemetry", name]));
  const shown = fields.filter((f) => f.show?.(now) ?? true);
  const form = useId();
  const hidden = own.filter((p) => !shown.some((f) => f.key === p.path[2]));
  return (
    <Panel
      title={title}
      actions={
        <>
          {item && <Button onClick={() => setItem(null)}>Undo</Button>}
          <Button type="submit" form={form} disabled={!item || !operate || edit.isPending}>
            Save to draft
          </Button>
        </>
      }
    >
      <form
        id={form}
        className="@container space-y-3 px-4 py-3"
        onSubmit={(e) => {
          e.preventDefault();
          void edit.mutateAsync((c) => void (c.telemetry = { ...c.telemetry, [name]: clean(now) })).then(() => setItem(null), () => {});
        }}
      >
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        {hidden.map((p) => (
          <Notice key={p.message} tone="bad">
            {p.message}
          </Notice>
        ))}
        <PartOf value={`telemetry.${name}`}><Lines fields={shown}>{(f) => (
          <div key={f.key} className={wholeLine(f) ? "col-span-full" : "min-w-0"}><Input field={f} item={now} config={config} disabled={!operate} onChange={(v) => setItem({ ...now, [f.key]: v })} problems={own.filter((p) => same(now[f.key], saved[f.key]) && p.path[2] === f.key).map((p) => (p.path.length > 4 ? `${p.path[3]}: ${p.message}` : p.message))} /></div>
        )}</Lines></PartOf>
      </form>
    </Panel>
  );
}

const tones = { working: "good", waiting: "plain", fault: "bad" } as const;

export function TelemetryPage() {
  const draft = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const live = useQuery({ queryKey: ["telemetry"], queryFn: () => take(client.GET("/status/telemetry")), refetchInterval: 5000, enabled: scope.kind !== "shared" });
  const [open, setOpen] = useState<{ list: List; item: Item; at: number } | null>(null);
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config, problems } = draft.data;
  const change = (list: List, f: (l: Item[]) => void) =>
    edit.mutateAsync((c) => {
      const t: Telemetry = (c.telemetry ??= {});
      f((t[list] ??= []) as Item[]);
    });
  const rows = (Object.keys(lists) as List[]).flatMap((list) => ((config.telemetry?.[list] ?? []) as Item[]).map((item, at) => ({ list, item, at })));
  const status = (type: string, name?: string) => live.data?.find((s) => s.type === type && (!name || s.name === name));
  const state = (s: ReturnType<typeof status>) =>
    s ? (
      <>
        <Tag tone={tones[s.state]}>{s.state}</Tag>
        {s.error && <p className="mt-1 max-w-sm text-xs break-words text-bad">{s.error}</p>}
      </>
    ) : scope.kind === "shared" ? (
      "—"
    ) : (
      <Tag>not running</Tag>
    );
  const cloud = status("open-telemetry");
  return (
    <>
      <PageHead title="Telemetry" about={texts.telemetry}>
        {operate && (
          <>
            <Button look="main" onClick={() => setOpen({ list: "logServers", item: lists.logServers.fresh, at: -1 })}>
              <Plus size={16} /> Add log server
            </Button>
            <Button onClick={() => setOpen({ list: "flowCollectors", item: lists.flowCollectors.fresh, at: -1 })}>
              <Plus size={16} /> Add flow collector
            </Button>
          </>
        )}
      </PageHead>
      <div className="mb-4 space-y-2 empty:hidden">
        {live.error && <Notice tone="bad">{live.error.message}</Notice>}
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
      </div>
      <Panel title="Destinations">
        <Table head={["Name", "Type", "Server", "State", "Sent", "Dropped", "Last sent", ""]} empty="Nothing is sent yet. Add a log server or a flow collector, or turn on OpenTelemetry below.">
          {[
            ...rows.map(({ list, item, at }) => {
              const s = status(lists[list].type, String(item.name));
              const key = String(item.name);
              return (
                <tr key={`${list}-${key}-${at}`} className={offRow(item.disabled)}>
                  <Cell>
                    <Turn name={key} off={!!item.disabled} path={["telemetry", list, key]} disabled={!operate || edit.isPending} onTurn={(off) => void change(list, (l) => l.filter((x) => x.name === key).forEach((x) => setOff(x, off))).catch(() => {})}>
                      <span className="font-medium">{key}</span>
                      {item.description ? <p className="text-xs text-soft">{String(item.description)}</p> : null}
                    </Turn>
                    {problems
                      .filter((p) => samePath(p.path, ["telemetry", list, key]))
                      .map((p) => (
                        <p key={p.message} className="mt-1 max-w-sm text-xs text-bad">
                          {p.message}
                        </p>
                      ))}
                  </Cell>
                  <Cell>{list === "logServers" ? "Log server" : "Flow collector"}</Cell>
                  <Cell className="font-mono">{String(item.host)}</Cell>
                  <Cell>{state(s)}</Cell>
                  <Cell className="tabular-nums">{s ? s.sent.toLocaleString() : "—"}</Cell>
                  <Cell className="tabular-nums">{s ? s.lost.toLocaleString() : "—"}</Cell>
                  <Cell className="whitespace-nowrap">{s?.lastSent ? when(s.lastSent) : "—"}</Cell>
                  <Cell className="w-0 py-1">
                    <div className={operate ? "flex justify-end" : "hidden"}>
                      <IconButton label={`Edit ${key}`} onClick={() => setOpen({ list, item, at })}>
                        <Pencil size={16} />
                      </IconButton>
                      <IconButton label={`Delete ${key}`} disabled={edit.isPending} onClick={() => void change(list, (l) => drop(l, (x) => x.name === key)).catch(() => {})}>
                        <Trash2 size={16} />
                      </IconButton>
                    </div>
                  </Cell>
                </tr>
              );
            }),
            ...(cloud
              ? [
                  <tr key="open-telemetry">
                    <Cell className="font-medium">OpenTelemetry</Cell>
                    <Cell>OpenTelemetry</Cell>
                    <Cell className="font-mono break-all">{config.telemetry?.openTelemetry?.url ?? "—"}</Cell>
                    <Cell>{state(cloud)}</Cell>
                    <Cell className="tabular-nums">{cloud.sent.toLocaleString()}</Cell>
                    <Cell className="tabular-nums">{cloud.lost.toLocaleString()}</Cell>
                    <Cell className="whitespace-nowrap">{cloud.lastSent ? when(cloud.lastSent) : "—"}</Cell>
                    <Cell />
                  </tr>,
                ]
              : []),
          ]}
        </Table>
      </Panel>
      <div className="mt-4 space-y-4">
        <Settings name="openTelemetry" title="OpenTelemetry" fields={openTelemetry} config={config} />
        <DnsTracing config={config} />
        <Settings name="snmp" title="SNMP" fields={snmp} config={config} />
        <Panel title="Prometheus" about={{ doc: "telemetry", text: "Scrape endpoint in the Prometheus exposition format. It is reachable from zones with `https` in their management access. The scraper needs an API token as a bearer token. Create one on the page Your account with the role metrics, which can read nothing else." }}>
          <div className="space-y-3 p-4 text-sm">
                        <p className="font-mono break-all">{scope.kind === "own" ? window.location.origin : "https://<firewall>"}/api/v1/metrics</p>
          </div>
        </Panel>
      </div>
      {open && (
        <Editor
          title={`${open.at < 0 ? "Add" : "Edit"} ${lists[open.list].noun}${open.at < 0 ? "" : ` ${String(open.item.name)}`}`}
          fields={lists[open.list].fields}
          initial={open.item}
          config={config}
          problems={problems}
          path={open.at < 0 ? [] : ["telemetry", open.list, String(open.item.name)]}
          keyField="name"
          of={`telemetry.${open.list}`}
          taken={((config.telemetry?.[open.list] ?? []) as Item[]).filter((_, i) => i !== open.at).map((x) => String(x.name))}
          onClose={() => setOpen(null)}
          onSave={(item) =>
            change(open.list, (l) => {
              const i = open.at < 0 ? -1 : l.findIndex((x) => x.name === open.item.name);
              if (i < 0) l.push(item);
              else l[i] = item;
            })
          }
        />
      )}
    </>
  );
}
