import { useQuery } from "@tanstack/react-query";
import type { components } from "../schema";
import { type Config, client, take, useDraft, useEdit, useHardware, useRights } from "../api";
import { CollectionPage } from "../collection";
import type { Field, Item } from "../form";
import { making } from "../making";
import { certificates, fixedObjects } from "../objects";
import { scope } from "../scope";
import { Cell, Check, Notice, PageHead, Panel, Table, Tag } from "../ui";
import { descriptionField, nameColumn, nameField } from "./collections";
import { Section } from "./system";

type Source = components["schemas"]["TimeSourceStatus"];
type Device = components["schemas"]["TimeDevice"];

const kinds: Record<string, string> = {
  server: "Time server",
  pool: "Pool of time servers",
  gps: "GPS or other satellite receiver",
  pulse: "Pulse each second (PPS)",
  clock: "Hardware clock (PTP)",
};

const states: Record<Source["state"], { label: string; tone: "good" | "plain" | "warn" | "bad" }> = {
  followed: { label: "followed", tone: "good" },
  combined: { label: "counts too", tone: "good" },
  spare: { label: "spare", tone: "plain" },
  wrong: { label: "disagrees", tone: "bad" },
  unsteady: { label: "unsteady", tone: "warn" },
  unusable: { label: "no good answer", tone: "warn" },
};

/** A short time with a unit that fits. */
const span = (s?: number) => {
  if (s === undefined) return "—";
  const x = Math.abs(s);
  return x < 1e-3 ? `${(s * 1e6).toFixed(1)} µs` : x < 1 ? `${(s * 1e3).toFixed(1)} ms` : `${s.toFixed(1)} s`;
};
const age = (s?: number) => (s === undefined ? "never" : s < 120 ? `${s} seconds ago` : s < 7200 ? `${Math.round(s / 60)} minutes ago` : `${Math.round(s / 3600)} hours ago`);

const remote = (i: Item) => i.type === "server" || i.type === "pool";
const local = (i: Item) => !remote(i);

const sourceFields = (devices: Device[], can: ReturnType<typeof useHardware>["can"]): Field[] => {
  const of = (kind: string) => () => devices.filter((d) => d.kind === kind).map((d) => ({ value: d.path, label: `${d.label} (${d.path})` }));
  const found = "The list shows what is connected now. You can also type a device";
  return [
    nameField,
    { key: "type", label: "Kind", type: "choice", options: (_, i) => Object.entries(kinds).filter(([k]) => k === i.type || k === "server" || k === "pool" || can(k as "gps" | "pulse" | "clock")).map(([value, label]) => ({ value, label })) },
    { key: "address", label: "Name or address", options: fixedObjects, placeholder: "time.example.com", show: remote },
    { key: "nts", label: "Encrypt and check the answers (NTS)", type: "check", show: (i) => remote(i) && !i.key, help: "The server must offer it, such as time.cloudflare.com and nts.netnod.se" },
    { key: "key", label: "Key", type: "choice", none: "No key", options: keys, show: (i) => remote(i) && !i.nts, help: "For a server that signs its answers with a key you both know" },
    { key: "device", label: "Receiver", options: of("gps"), placeholder: "/dev/ttyACM0", show: (i) => i.type === "gps", help: `On a USB or serial port. ${found}` },
    { key: "device", label: "Pulse", options: of("pulse"), placeholder: "/dev/pps0", show: (i) => i.type === "pulse", help: `It says when a second starts, not which one, so it needs another source too. ${found}` },
    { key: "device", label: "Clock", options: of("clock"), placeholder: "/dev/ptp0", show: (i) => i.type === "clock", help: `Something else must keep it right, such as the host of a virtual machine. ${found}` },
    descriptionField,
    { key: "pulseDevice", label: "Separate pulse of the receiver", options: of("pulse"), placeholder: "/dev/pps0", show: (i) => i.type === "gps", more: true, help: "A pulse on the same cable is found by itself" },
    { key: "offsetMs", label: "Correction in milliseconds", type: "number", placeholder: "0", show: (i) => i.type === "gps" || i.type === "clock", more: true, help: "Added to the time of the device. For a receiver without a pulse, how long after the second its message starts" },
    { key: "prefer", label: "Prefer this source", type: "check", more: true },
    { key: "disabled", label: "Turn off without deleting", type: "check", more: true },
  ];
};

const keys = making((c: Config) => (c.timeKeys ?? []).map((k) => ({ value: k.id, label: `Key ${k.id}` })), "timeKeys");

const servers: Field[] = [
  { key: "servers", label: "Time servers", type: "list", options: fixedObjects, placeholder: "pool.ntp.org", help: "Three or more let the firewall notice one that is wrong" },
];

const answers: Field[] = [
  { key: "intercept", label: "Also answer devices that ask another time server", type: "check", help: "For devices with a fixed time server, or without internet access" },
  { key: "keepServing", label: "Give the time even if no source ever answered", type: "check", help: "For a network without internet: the devices then agree with each other, even if the time is wrong" },
  { key: "certificate", label: "Certificate for encrypted requests (NTS)", type: "choice", none: "No encryption", options: certificates, help: "Devices then ask by a name in this certificate" },
];

/** Which zones may ask, so that nobody has to look for it on the page Zones. */
function Asking({ config }: { config: Config }) {
  const edit = useEdit();
  const { operate } = useRights();
  return (
    <Panel title="Who may ask this firewall">
      <div className="space-y-3 p-5">
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        <p className="text-sm text-soft">Devices in these zones can use the firewall as their time server. Those that get their address from it learn this by themselves.</p>
        <div className="flex flex-wrap gap-x-6 gap-y-2">
          {config.zones.map((z) => (
            <Check
              key={z.name}
              checked={z.access?.includes("ntp") ?? false}
              disabled={!operate || edit.isPending}
              onChange={(e) => {
                const on = e.target.checked;
                edit.mutate((c) => {
                  const zone = c.zones.find((x) => x.name === z.name);
                  if (zone) zone.access = [...(zone.access ?? []).filter((a) => a !== "ntp"), ...(on ? (["ntp"] as const) : [])];
                });
              }}
            >
              {z.name}
            </Check>
          ))}
        </div>
      </div>
    </Panel>
  );
}

function Live() {
  const { data: s, error } = useQuery({ queryKey: ["time"], queryFn: () => take(client.GET("/status/time")), refetchInterval: 5000 });
  if (!s) return error ? <Notice tone="bad">{error.message}</Notice> : null;
  return (
    <div className="mb-8 space-y-6">
      <Panel title="The clock now">
        <div className="space-y-4 p-5">
          {error && <Notice tone="bad">{error.message}</Notice>}
          {s.error ? (
            <Notice tone="bad">{s.error}</Notice>
          ) : s.synchronized ? (
            <Notice tone="good">
              The clock follows {s.source ?? "several sources"} and is right to within {span(s.accuracySeconds)}.
            </Notice>
          ) : (
            <Notice tone="warn">The clock follows no source yet. After a start or a change this takes up to a minute.</Notice>
          )}
        </div>
        {s.sources.length > 0 && (
          <Table head={["Source", "State", "Stratum", "Last 8 requests", "Last answer", "Clock is ahead", "Checked"]} empty="">
            {s.sources.map((x, i) => (
              <tr key={i}>
                <Cell>
                  {x.name}
                  {x.pulse && " (pulse)"}
                  {x.address && <p className="font-mono text-xs text-soft">{x.address}</p>}
                </Cell>
                <Cell>
                  <Tag tone={states[x.state].tone}>{states[x.state].label}</Tag>
                </Cell>
                <Cell>{x.stratum ?? "—"}</Cell>
                <Cell>{x.answered} answered</Cell>
                <Cell className="whitespace-nowrap">{age(x.lastSeconds)}</Cell>
                <Cell className="whitespace-nowrap">{span(x.offsetSeconds)}</Cell>
                <Cell>{x.authenticated === "nts" ? "NTS" : x.authenticated === "key" ? "key" : "—"}</Cell>
              </tr>
            ))}
          </Table>
        )}
      </Panel>
      {s.receivers.length > 0 && (
        <Panel title="Receivers and clocks">
          <Table head={["Name", "State", "Satellites", "Pulse", "Device"]} empty="">
            {s.receivers.map((x) => (
              <tr key={x.name}>
                <Cell>{x.name}</Cell>
                <Cell>
                  <Tag tone={x.working ? "good" : "bad"}>{x.working ? "works" : x.connected ? "no time" : "not connected"}</Tag>
                  {x.error && <p className="mt-1 max-w-xs text-xs text-soft">{x.error}</p>}
                </Cell>
                <Cell>{x.satellites === undefined ? "—" : `${x.satellites} in use${x.inView === undefined ? "" : `, ${x.inView} in view`}`}</Cell>
                <Cell>{x.pulse === undefined ? "—" : x.pulse ? "yes" : "no"}</Cell>
                <Cell className="font-mono text-xs break-all">{x.device}</Cell>
              </tr>
            ))}
          </Table>
        </Panel>
      )}
    </div>
  );
}

function Clients() {
  const { data: s } = useQuery({ queryKey: ["time"], queryFn: () => take(client.GET("/status/time")), refetchInterval: 5000 });
  if (!s?.serving) return null;
  return (
    <Panel title="Devices that asked" className="mt-10">
      <Table head={["Address", "Requests", "Refused for asking too often", "Last"]} empty="No device has asked since the time service started.">
        {s.clients.map((x) => (
          <tr key={x.address}>
            <Cell className="font-mono">{x.address}</Cell>
            <Cell>{x.requests}</Cell>
            <Cell>{x.dropped}</Cell>
            <Cell className="whitespace-nowrap">{age(x.lastSeconds)}</Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

export function Time() {
  const { data, error } = useDraft();
  const own = scope.kind !== "shared";
  const devices = useQuery({ queryKey: ["time-devices"], queryFn: () => take(client.GET("/status/time/devices")), refetchInterval: 10000, enabled: own });
  const { can } = useHardware();
  if (!data) return <p className="text-soft">{error?.message ?? "Loading…"}</p>;
  const { config } = data;
  return (
    <>
      <PageHead title="Time" about="Keeps the clock of the firewall right, from time servers (NTP) or a receiver of its own, and gives the time to your network." />
      {own && <Live />}
      <div className="mb-10 grid items-start gap-5 xl:grid-cols-2">
        <Section part={{ key: "ntp", title: "Where the time comes from", fields: servers }} config={config} />
        <Section part={{ key: "ntp", title: "How the network gets it", fields: answers }} config={config} look="plain" />
        {own && <Asking config={config} />}
      </div>
      <CollectionPage
        name="timeSources"
        minor
        part
        noun="time source"
        title="Other time sources"
        about="A GPS receiver or another clock on this machine, and time servers that need encryption or a key. They count next to the servers above."
        empty="No other time sources."
        fresh={() => ({ name: "", type: own && can("gps") ? "gps" : "server" })}
        columns={[
          nameColumn,
          { head: "Kind", cell: (i) => kinds[String(i.type)] },
          { head: "Server or device", cell: (i) => <span className="font-mono text-xs break-all">{String((local(i) ? i.device : i.address) ?? "—")}</span> },
          { head: "Checked", cell: (i) => (i.nts ? "NTS" : i.key ? `key ${i.key}` : "—") },
          { head: "", cell: (i) => (i.disabled ? <Tag>off</Tag> : i.prefer ? <Tag>preferred</Tag> : null) },
        ]}
        fields={sourceFields(devices.data ?? [], can)}
      />
      <CollectionPage
        name="timeKeys"
        minor
        part
        keyField="id"
        noun="key"
        title="Keys"
        about="Secrets that this firewall shares with a time server, or with devices that check its answers. Both sides use the same number, method and secret."
        empty="No keys. Most time servers need none."
        fresh={() => ({ id: "", type: "sha256" })}
        columns={[
          { head: "Number", cell: (i) => <span className="font-mono">{String(i.id)}</span> },
          { head: "Method", cell: (i) => String(i.type).toUpperCase() },
        ]}
        fields={[
          { key: "id", label: "Number", placeholder: "1" },
          { key: "type", label: "Method", type: "choice", options: () => [{ value: "sha256", label: "SHA-256" }, { value: "sha1", label: "SHA-1, for older equipment" }, { value: "md5", label: "MD5, only if nothing else works" }] },
          { key: "secret", label: "Secret", type: "password", help: "Start with HEX: to enter bytes in hexadecimal" },
        ]}
      />
      {own && <Clients />}
    </>
  );
}
