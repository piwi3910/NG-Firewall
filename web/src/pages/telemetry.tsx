import { useQuery } from "@tanstack/react-query";
import { Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { type Config, client, drop, samePath, take, useDraft, useEdit, useRights } from "../api";
import { choices, Editor, type Field, Input, type Item, same } from "../form";
import { Lines } from "../lines";
import { scope } from "../scope";
import { offRow, setOff, Turn } from "../turn";
import { Button, Cell, IconButton, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { descriptionField, disabledField, nameField, names, offField } from "./collections";
import { fixedObjects } from "../objects";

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
      { key: "host", label: "Server", net: {}, options: fixedObjects, placeholder: "logs.example.com", help: "Host name or address of a syslog server" },
      {
        key: "protocol",
        label: "How to send",
        type: "choice",
        options: () => [
          { value: "tls", label: "Encrypted (TLS)" },
          { value: "tcp", label: "TCP, not encrypted" },
          { value: "udp", label: "UDP, not encrypted, entries can get lost" },
        ],
      },
      {
        key: "format",
        label: "Written for",
        type: "choice",
        none: "Any syslog server (plain fields)",
        options: () => [
          { value: "splunk", label: "Splunk (Common Information Model)" },
          { value: "cef", label: "Microsoft Sentinel or ArcSight (CEF)" },
          { value: "ecs", label: "Elastic (ECS)" },
          { value: "leef", label: "IBM QRadar (LEEF)" },
          { value: "ocsf", label: "Amazon Security Lake and others (OCSF)" },
        ],
        help: "The format and field names that your security product (SIEM) expects",
      },
      { key: "port", label: "Port", type: "number", help: "Empty means 6514 for TLS, 601 for TCP and 514 for UDP" },
      { key: "certificate", label: "Certificate to trust", show: is("protocol", "tls"), help: "Only if the server has a certificate of your own authority or one it made itself" },
      { key: "kinds", label: "What to send", type: "list", only: true, options: kinds, help: "Empty means everything except connection, which is an entry for every connection when it ends" },
      {
        key: "header",
        label: "Before each entry",
        type: "choice",
        none: "What the product expects",
        more: true,
        options: () => [
          { value: "rfc5424", label: "Syslog header (RFC 5424)" },
          { value: "rfc3164", label: "Older syslog header (RFC 3164)" },
          { value: "none", label: "Nothing" },
        ],
      },
      {
        key: "framing",
        label: "Between entries",
        type: "choice",
        none: "What the product expects",
        more: true,
        show: is("protocol", "tls", "tcp"),
        options: () => [
          { value: "line", label: "A new line" },
          { value: "length", label: "The length of each entry (RFC 5425)" },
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
      { key: "host", label: "Collector", net: {}, options: fixedObjects, placeholder: "flows.example.com", help: "Host name or address of a program that reads IPFIX" },
      { key: "port", label: "UDP port", type: "number", placeholder: "4739" },
      disabledField,
    ],
  },
};

const openTelemetry: Field[] = [
  { key: "enabled", label: "Send to an OpenTelemetry collector or cloud service", type: "check" },
  { key: "url", label: "Address", placeholder: "https://collector.example.com:4318", show: on, help: "For OTLP over HTTP, without /v1/metrics" },
  { key: "authorization", label: "Authorization", type: "password", show: on, help: "Value of the Authorization header, such as Bearer and a key" },
  { key: "certificate", label: "Certificate to trust", show: on, help: "Only if the service has a certificate of your own authority or one it made itself" },
  { key: "intervalSeconds", label: "Seconds between measurements", type: "number", placeholder: "60", show: on },
  { key: "noMetrics", label: "Send no measurements", type: "check", show: on },
  { key: "logs", label: "Log entries to send", type: "list", only: true, options: kinds, show: on, help: "Empty means none" },
];

const snmp: Field[] = [
  { key: "enabled", label: "Answer SNMP", type: "check", help: "Monitoring programs can read the state of the firewall and change nothing" },
  { key: "zones", label: "Zones that may ask", type: "list", only: true, options: names("zones"), show: on },
  { key: "sources", label: "Addresses that may ask", type: "list", only: true, options: names("addresses"), show: on, help: "Empty means everyone in these zones" },
  {
    key: "users",
    label: "Users of version 3",
    type: "items",
    show: on,
    help: "Choose SHA-256 and AES-128 in the monitoring program. Without an encryption password, the first one is used for both",
    fields: [
      { key: "name", label: "Name" },
      { key: "password", label: "Password", type: "password" },
      { key: "encryptionPassword", label: "Encryption password", type: "password" },
      offField,
    ],
  },
  { key: "community", label: "Community of version 2c", type: "password", show: on, help: "Travels unencrypted. Use version 3 users where you can" },
  { key: "location", label: "Location", show: on },
  { key: "contact", label: "Contact", show: on },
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
  const hidden = own.filter((p) => !shown.some((f) => f.key === p.path[2]));
  return (
    <Panel title={title}>
      <form
        className="@container space-y-5 p-5"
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
        <Lines fields={shown} grid="grid gap-x-5 gap-y-5 @2xl:grid-cols-2 @5xl:grid-cols-3">{(f) => (
          <div key={f.key} className={f.type === "items" ? "col-span-full" : "min-w-0"}><Input field={f} item={now} config={config} disabled={!operate} onChange={(v) => setItem({ ...now, [f.key]: v })} problems={own.filter((p) => same(now[f.key], saved[f.key]) && p.path[2] === f.key).map((p) => (p.path.length > 4 ? `${p.path[3]}: ${p.message}` : p.message))} /></div>
        )}</Lines>
        <div className="flex justify-end gap-2">
          {item && <Button onClick={() => setItem(null)}>Undo</Button>}
          <Button type="submit" disabled={!item || !operate || edit.isPending}>
            Save to draft
          </Button>
        </div>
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
      <PageHead title="Telemetry" about="Syslog, IPFIX, OpenTelemetry and SNMP: send logs, measurements and traffic records to your monitoring tools. What you leave off uses nothing.">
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
        <Table head={["Name", "Type", "Server", "State", "Sent", "Lost", "Last sent", ""]} empty="Nothing is sent yet. Add a log server or a flow collector, or turn on OpenTelemetry below.">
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
      <div className="mt-6 grid items-start gap-5 xl:grid-cols-2">
        <Settings name="openTelemetry" title="OpenTelemetry" fields={openTelemetry} config={config} />
        <Settings name="snmp" title="SNMP" fields={snmp} config={config} />
        <Panel title="Prometheus">
          <div className="space-y-3 p-5 text-sm">
            <p>Prometheus and programs like it can collect the measurements themselves, from a zone with https access:</p>
            <p className="font-mono break-all">{scope.kind === "own" ? window.location.origin : "https://<firewall>"}/api/v1/metrics</p>
            <p className="text-soft">They need an API token. Make one on the page Your account with the role metrics, which can read nothing else.</p>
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
