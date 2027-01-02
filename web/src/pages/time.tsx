import { useQuery } from "@tanstack/react-query";
import type { components } from "../schema";
import { type Config, client, take, useDraft, useEdit, useHardware, useRights } from "../api";
import { CollectionPage } from "../collection";
import type { Field, Item } from "../form";
import { making } from "../making";
import { certificates, fixedObjects, ports } from "../objects";
import { scope } from "../scope";
import { Cell, Check, Notice, PageHead, Panel, Table, Tag } from "../ui";
import { descriptionField, disabledField, nameColumn, nameField } from "./collections";
import { Section } from "./system";

type Source = components["schemas"]["TimeSourceStatus"];
type Device = components["schemas"]["TimeDevice"];
type Ability = components["schemas"]["PtpAbility"];
type Precise = components["schemas"]["PtpPort"];

const kinds: Record<string, string> = {
  server: "NTP server",
  pool: "NTP pool",
  gps: "GNSS receiver (GPS)",
  pulse: "PPS",
  ptp: "PTP grandmaster",
  clock: "PTP hardware clock (PHC)",
};

const states: Record<Source["state"], { label: string; tone: "good" | "plain" | "warn" | "bad" }> = {
  followed: { label: "selected", tone: "good" },
  combined: { label: "combined", tone: "good" },
  spare: { label: "candidate", tone: "plain" },
  wrong: { label: "falseticker", tone: "bad" },
  unsteady: { label: "unstable", tone: "warn" },
  unusable: { label: "unusable", tone: "warn" },
};

/** A short time with a unit that fits. */
const span = (s?: number) => {
  if (s === undefined) return "—";
  const x = Math.abs(s);
  return x < 1e-6 ? `${Math.round(s * 1e9)} ns` : x < 1e-3 ? `${(s * 1e6).toFixed(1)} µs` : x < 1 ? `${(s * 1e3).toFixed(1)} ms` : `${s.toFixed(1)} s`;
};
const age = (s?: number) => (s === undefined ? "never" : s < 120 ? `${s} seconds ago` : s < 7200 ? `${Math.round(s / 60)} minutes ago` : `${Math.round(s / 3600)} hours ago`);

const remote = (i: Item) => i.type === "server" || i.type === "pool";
const local = (i: Item) => !remote(i);

/** Ports and VLANs, with what each can do. One that can't do PTP at all stays out. */
const precisePorts = (abilities: Ability[]) =>
  making(
    (c: Config) =>
      ports(c, c.interfaces.filter((i) => ["ethernet", "vlan", "bond"].includes(i.type))).flatMap((o) => {
        const a = abilities.find((x) => x.interface === o.value);
        if (a && !a.hardware && !a.software) return [];
        return [{ ...o, label: a ? `${o.value}, ${a.hardware ? "hardware" : "software"}` : o.value }];
      }),
    "interfaces",
  );
/** What both sides of PTP have to agree on. */
const agreed = (show?: (i: Item) => boolean): Field[] => [
  { key: "transport", label: "Transport", type: "choice", none: "UDP over IPv4", options: () => [{ value: "ipv6", label: "UDP over IPv6" }, { value: "ethernet", label: "Layer 2 (Ethernet)" }], show, help: "The same on both sides. A port that is part of a bridge needs Ethernet" },
  { key: "domain", label: "PTP domain", type: "number", placeholder: "0", show, more: true, help: "From 0 to 127, the same on both sides" },
  { key: "delay", label: "Delay mechanism", type: "choice", none: "End-to-end (E2E)", options: () => [{ value: "peer-to-peer", label: "Peer-to-peer (P2P)" }], show, more: true, help: "From neighbor to neighbor needs switches that know PTP, or a direct cable" },
];

const sourceFields = (devices: Device[], abilities: Ability[], can: ReturnType<typeof useHardware>["can"]): Field[] => {
  const of = (kind: string) => () => devices.filter((d) => d.kind === kind).map((d) => ({ value: d.path, label: `${d.label} (${d.path})` }));
  const found = "The list shows what is connected now. You can also type a device";
  return [
    nameField,
    { key: "type", label: "Type", type: "choice", options: (_, i) => Object.entries(kinds).filter(([k]) => k === i.type || k === "server" || k === "pool" || k === "ptp" || can(k as "gps" | "pulse" | "clock")).map(([value, label]) => ({ value, label })) },
    { key: "address", label: "Hostname or IP", options: fixedObjects, placeholder: "time.example.com", show: remote },
    { key: "nts", label: "NTS", type: "check", show: (i) => remote(i) && !i.key, help: "The server must offer it, such as time.cloudflare.com and nts.netnod.se" },
    { key: "key", label: "Key", type: "choice", none: "None", options: keys, show: (i) => remote(i) && !i.nts, help: "For a server that signs its answers with a key you both know" },
    { key: "device", label: "GNSS device", options: of("gps"), placeholder: "/dev/ttyACM0", show: (i) => i.type === "gps", help: `On a USB or serial port. ${found}` },
    { key: "device", label: "PPS device", options: of("pulse"), placeholder: "/dev/pps0", show: (i) => i.type === "pulse", help: `It says when a second starts, not which one, so it needs another source too. ${found}` },
    { key: "device", label: "Clock", options: of("clock"), placeholder: "/dev/ptp0", show: (i) => i.type === "clock", help: `Something else must keep it right, such as the host of a virtual machine. ${found}` },
    { key: "interface", label: "Interface", type: "choice", options: precisePorts(abilities), show: (i) => i.type === "ptp", help: "The firewall finds the server in the network of this interface. Time stamps in hardware are far more exact than in software" },
    ...agreed((i) => i.type === "ptp"),
    descriptionField,
    { key: "pulseDevice", label: "PPS refclock", options: of("pulse"), placeholder: "/dev/pps0", show: (i) => i.type === "gps", more: true, help: "A pulse on the same cable is found by itself" },
    { key: "offsetMs", label: "Offset (ms)", type: "number", placeholder: "0", show: (i) => i.type === "gps" || i.type === "clock", more: true, help: "Added to the time of the device. For a receiver without a pulse, how long after the second its message starts" },
    { key: "prefer", label: "Preferred", type: "check", more: true },
    { key: "disabled", label: "Disabled", type: "check", more: true },
  ];
};

const keys = making((c: Config) => (c.timeKeys ?? []).map((k) => ({ value: k.id, label: `Key ${k.id}` })), "timeKeys");

const servers: Field[] = [
  { key: "servers", label: "NTP sources", type: "list", options: fixedObjects, placeholder: "pool.ntp.org", help: "Three or more let the firewall notice one that is wrong" },
];

const answers: Field[] = [
  { key: "intercept", label: "Redirect external NTP requests (NTP interception)", type: "check", help: "For devices with a fixed time server, or without internet access" },
  { key: "keepServing", label: "Local stratum (serve time when unsynchronized)", type: "check", help: "For a network without internet: the devices then agree with each other, even if the time is wrong" },
  { key: "certificate", label: "NTS server certificate", type: "choice", none: "None", options: certificates, help: "Devices then ask by a name in this certificate" },
];

/** Which zones may ask, so that nobody has to look for it on the page Zones. */
function Asking({ config }: { config: Config }) {
  const edit = useEdit();
  const { operate } = useRights();
  return (
    <Panel title="Access control" about="Devices in these zones can use the firewall as their time server. Those that get their address from it learn this by themselves.">
      <div className="space-y-3 p-4">
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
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

const doing: Record<Precise["state"], { label: string; tone: "good" | "warn" | "bad" }> = {
  following: { label: "time receiver", tone: "good" },
  serving: { label: "time transmitter", tone: "good" },
  waiting: { label: "waiting", tone: "warn" },
  fault: { label: "faulty", tone: "bad" },
};

function PreciseNow({ ports }: { ports: Precise[] }) {
  return (
    <Panel title="PTP">
      <Table head={["Interface", "State", "Timestamping", "Grandmaster", "Clock offset", "Mean path delay", "Requests"]} empty="">
        {ports.map((x) => (
          <tr key={`${x.interface} ${x.role}`}>
            <Cell>
              <span className="font-mono">{x.interface}</span>
              <p className="text-xs text-soft">{x.role === "client" ? `time source ${x.source}` : "server for its network"}</p>
            </Cell>
            <Cell>
              <Tag tone={doing[x.state].tone}>{doing[x.state].label}</Tag>
              {(x.error ?? (x.state === "waiting" && x.role === "client")) && <p className="mt-1 max-w-xs text-xs text-soft">{x.error ?? "No PTP server was heard yet"}</p>}
            </Cell>
            <Cell>
              <Tag tone={x.stamps === "hardware" ? "good" : "plain"}>{x.stamps}</Tag>
              {x.note && <p className="mt-1 max-w-xs text-xs text-soft">{x.note}</p>}
            </Cell>
            <Cell>
              {x.server ? <span className="font-mono text-xs">{x.server}</span> : "—"}
              {x.server && x.serverClass !== undefined && <p className="text-xs text-soft">class {x.serverClass}</p>}
            </Cell>
            <Cell className="whitespace-nowrap">{span(x.offsetSeconds)}</Cell>
            <Cell className="whitespace-nowrap">{span(x.delaySeconds)}</Cell>
            <Cell>{x.requests ?? "—"}</Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

function Live() {
  const { data: s, error } = useQuery({ queryKey: ["time"], queryFn: () => take(client.GET("/status/time")), refetchInterval: 5000 });
  if (!s) return error ? <Notice tone="bad">{error.message}</Notice> : null;
  return (
    <div className="mb-4 space-y-4">
      <Panel title="Synchronization status">
        <div className="space-y-4 p-4">
          {error && <Notice tone="bad">{error.message}</Notice>}
          {s.error ? (
            <Notice tone="bad">{s.error}</Notice>
          ) : s.synchronized ? (
            <Notice tone="good">
              Synchronized to {s.source ?? "combined sources"}, root dispersion {span(s.accuracySeconds)}.
            </Notice>
          ) : (
            <Notice tone="warn">The clock follows no source yet. After a start or a change this takes up to a minute.</Notice>
          )}
        </div>
        {s.sources.length > 0 && (
          <Table head={["Source", "State", "Stratum", "Reach (last 8 polls)", "Last response", "Clock offset", "Authentication"]} empty="">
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
      {s.ptp && s.ptp.length > 0 && <PreciseNow ports={s.ptp} />}
      {s.receivers.length > 0 && (
        <Panel title="Reference clocks">
          <Table head={["Name", "State", "Satellites", "PPS device", "Device"]} empty="">
            {s.receivers.map((x) => (
              <tr key={x.name}>
                <Cell>{x.name}</Cell>
                <Cell>
                  <Tag tone={x.working ? "good" : "bad"}>{x.working ? "synchronized" : x.connected ? "no fix" : "not connected"}</Tag>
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
    <Panel title="NTP clients" className="mt-4">
      <Table head={["Address", "Requests", "Rate limited", "Last request"]} empty="No device has asked since the time service started.">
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
  const abilities = useQuery({ queryKey: ["time-ports"], queryFn: () => take(client.GET("/status/time/ports")), refetchInterval: 10000, enabled: own });
  const { can } = useHardware();
  if (!data) return <p className="text-soft">{error?.message ?? "Loading…"}</p>;
  const { config } = data;
  return (
    <>
      <PageHead title="Time" />
      {own && <Live />}
      <div className="mb-4 space-y-4">
        <Section part={{ key: "ntp", title: "Time sources", fields: servers }} config={config} />
        <Section part={{ key: "ntp", title: "NTP server", fields: answers }} config={config} look="plain" />
        {own && <Asking config={config} />}
      </div>
      <CollectionPage
        name="timeSources"
        minor
        part
        noun="time source"
        title="Reference clocks"
        about="Count next to the servers above."
        empty="No other time sources."
        fresh={() => ({ name: "", type: own && can("gps") ? "gps" : "server" })}
        columns={[
          nameColumn,
          { head: "Type", cell: (i) => kinds[String(i.type)] },
          { head: "Server, interface or device", cell: (i) => <span className="font-mono text-xs break-all">{String((local(i) ? i.interface || i.device : i.address) ?? "—")}</span> },
          { head: "Authentication", cell: (i) => (i.nts ? "NTS" : i.key ? `key ${i.key}` : "—") },
          { head: "", cell: (i) => (i.prefer ? <Tag>preferred</Tag> : null) },
        ]}
        fields={sourceFields(devices.data ?? [], abilities.data ?? [], can)}
      />
      <CollectionPage
        name="ptpServers"
        minor
        part
        keyField="interface"
        noun="PTP server"
        title="PTP server"
        about="For devices that need the time more exactly than NTP gives it."
        empty="The firewall gives no time with PTP."
        fresh={() => ({ interface: "" })}
        columns={[
          { head: "Interface", cell: (i) => <span className="font-mono">{String(i.interface)}</span> },
          {
            head: "Timestamping",
            live: true,
            cell: (i) => {
              const a = abilities.data?.find((x) => x.interface === i.interface);
              return a ? <Tag tone={a.hardware ? "good" : "plain"}>{a.hardware ? "hardware" : a.software ? "software" : "none"}</Tag> : "—";
            },
          },
          { head: "Over", cell: (i) => ({ ipv6: "UDP over IPv6", ethernet: "Ethernet" })[String(i.transport)] ?? "UDP over IPv4" },
          { head: "PTP domain", cell: (i) => String(i.domain ?? 0) },
          { head: "Per second", cell: (i) => String(i.perSecond ?? 1) },
          { head: "", cell: (i) => (i.disabled ? <Tag>off</Tag> : null) },
        ]}
        fields={[
          { key: "interface", label: "Interface", type: "choice", options: precisePorts(abilities.data ?? []), help: "Time stamps in hardware are far more exact than in software, often below a microsecond. Software is good for some tens of microseconds" },
          ...agreed(),
          { key: "perSecond", label: "Sync interval (messages/s)", type: "choice", number: true, none: "1", options: () => [2, 4, 8, 16, 32, 64, 128].map((n) => ({ value: String(n), label: n === 8 ? "8 (AES67)" : `${n} times` })) },
          { key: "priority", label: "Priority", type: "number", placeholder: "128", more: true, help: "With several PTP servers, devices follow the lowest number" },
          descriptionField,
          disabledField,
        ]}
      />
      <CollectionPage
        name="timeKeys"
        minor
        part
        keyField="id"
        noun="symmetric key"
        title="Symmetric keys"
        about="Both sides use the same number, method and secret."
        empty="No keys. Most time servers need none."
        fresh={() => ({ id: "", type: "sha256" })}
        columns={[
          { head: "Key ID", cell: (i) => <span className="font-mono">{String(i.id)}</span> },
          { head: "Algorithm", cell: (i) => String(i.type).toUpperCase() },
        ]}
        fields={[
          { key: "id", label: "Key ID", placeholder: "1" },
          { key: "type", label: "Algorithm", type: "choice", options: () => [{ value: "sha256", label: "SHA-256" }, { value: "sha1", label: "SHA-1 (legacy)" }, { value: "md5", label: "MD5 (insecure)" }] },
          { key: "secret", label: "Secret", type: "password", help: "Start with HEX: to enter bytes in hexadecimal" },
        ]}
      />
      {own && <Clients />}
    </>
  );
}
