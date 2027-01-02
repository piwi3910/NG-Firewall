import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { type ReactNode, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { client, take, useDraft, useHardware } from "../api";
import { Missing } from "../commit";
import { colors, Legend, Spark, TimeChart } from "../charts";
import type { Option } from "../making";
import { ports } from "../objects";
import { Select } from "../picker";
import { PortIcon } from "../ports";
import type { components } from "../schema";
import { texts } from "../texts/hardware";
import { bytes, Cell, Choice, Notice, PageHead, Table, Tag, duration, rate, when } from "../ui";
import { Part, type Range, ranges, storedRange, storeRange, Tile } from "../card";

type Hardware = components["schemas"]["Hardware"];
type Drive = components["schemas"]["HardwareDrive"];
type Port = components["schemas"]["HardwarePort"];
type Kind = components["schemas"]["HardwareSeries"]["kind"];

const parts = [
  { value: "summary", label: "Summary" },
  { value: "processor", label: "CPU and memory" },
  { value: "sensors", label: "Temperatures and fans" },
  { value: "drives", label: "Drives" },
  { value: "ports", label: "Network adapters" },
  { value: "acceleration", label: "Acceleration" },
  { value: "capabilities", label: "Capabilities" },
] as const;
type View = (typeof parts)[number]["value"];

const some = (v: number | undefined, unit: string, digits = 0) => (v === undefined ? "—" : `${v.toFixed(digits)}${unit}`);
const percent = (v: number | undefined) => some(v, "%");
const degrees = (v: number | undefined) => some(v, " °C");
const count = (v: number | undefined) => (v === undefined ? "—" : v.toLocaleString(undefined, { maximumFractionDigits: 0 }));
const perSecond = (v: number | undefined) => (v === undefined ? "—" : `${bytes(Math.round(v))}/s`);

const healths: Record<Drive["health"], { label: string; tone: "good" | "warn" | "bad" | "plain" }> = {
  good: { label: "good", tone: "good" },
  warning: { label: "needs attention", tone: "warn" },
  failing: { label: "failing", tone: "bad" },
  unknown: { label: "not reported", tone: "plain" },
};
const kinds: Record<Drive["kind"], string> = { nvme: "NVMe", ssd: "SSD", hdd: "Hard disk", flash: "Flash" };

/** How full or busy something is. The number stands next to it. */
function Meter({ value, second }: { value: number; /** Part of the value that has the second colour. */ second?: number }) {
  const w = (v: number) => `${Math.min(100, Math.max(0, v))}%`;
  return (
    <span aria-hidden className="relative block h-1.5 w-full overflow-hidden rounded-full bg-hover">
      <span className="absolute inset-y-0 left-0 rounded-full" style={{ width: w(value), background: colors.receive }} />
      {second !== undefined && <span className="absolute inset-y-0 left-0" style={{ width: w(second), background: colors.send }} />}
    </span>
  );
}

function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 px-4 py-3 text-sm">
      {rows
        .filter(([, v]) => v !== undefined && v !== "")
        .map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-soft">{k}</dt>
            <dd className="min-w-0 break-words text-ink">{v}</dd>
          </div>
        ))}
    </dl>
  );
}

type Past = { of: (kind: Kind, name: string) => number[]; names: (kind: Kind) => string[]; from: number; step: number; empty: string };

function useHardwareHistory(range: Range): Past & { old: boolean; error: Error | null } {
  const q = useQuery({
    queryKey: ["hardware-history", range],
    queryFn: () => take(client.GET("/status/hardware/history", { params: { query: { range } } })),
    refetchInterval: range === "hour" ? 10_000 : 60_000,
    placeholderData: keepPreviousData,
  });
  const series = q.data?.series ?? [];
  return {
    of: (kind, name) => series.find((s) => s.kind === kind && s.name === name)?.values ?? [],
    names: (kind) => series.filter((s) => s.kind === kind).map((s) => s.name),
    from: Date.parse(q.data?.from ?? "") || 0,
    step: (q.data?.stepSeconds ?? 1) * 1000,
    empty: q.isPending ? "Loading…" : "Nothing measured yet. It takes a minute after the start.",
    old: q.isPlaceholderData,
    error: q.error,
  };
}

/** Chooses what a graph is about. */
function Which({ label, value, names, options = names.map((n) => ({ value: n })), onChange }: { label: string; value?: string; names: string[]; options?: Option[]; onChange: (v: string) => void }) {
  if (names.length < 2) return null;
  return (
    <Select label={label} className="w-auto! max-w-64 compact text-xs!" value={value ?? ""} onChange={onChange} options={options} />
  );
}

function ProcessorGraph({ past, className }: { past: Past; className: string }) {
  const series = [
    { label: "All", color: colors.receive, values: past.of("processor", "all") },
    { label: "Packet processing", color: colors.send, values: past.of("processor", "network") },
  ];
  return (
    <Part title="CPU" className={className} more={<Legend series={series} />}>
      <TimeChart label="CPU usage" series={series} from={past.from} step={past.step} format={(v) => `${Math.round(v * 10) / 10}%`} empty={past.empty} />
    </Part>
  );
}

function TemperatureGraph({ past, h, className }: { past: Past; h: Hardware; className: string }) {
  const [chosen, setChosen] = useState("");
  const names = h.temperatures.map((t) => t.name);
  const name = names.includes(chosen) ? chosen : names[0];
  return (
    <Part title="Temperature" className={className} more={<Which label="Sensor" value={name} names={names} onChange={setChosen} />}>
      <TimeChart label={`Temperature of ${name ?? "the firewall"}`} series={name ? [{ label: name, color: colors.plain, values: past.of("temperature", name) }] : []} from={past.from} step={past.step} format={(v) => `${Math.round(v * 10) / 10} °C`} empty={name ? past.empty : "This machine has no sensors that Linux can read."} />
    </Part>
  );
}

function DriveGraph({ past, h, className }: { past: Past; h: Hardware; className: string }) {
  const [chosen, setChosen] = useState("");
  const names = h.drives.map((d) => d.name);
  const name = names.includes(chosen) ? chosen : names[0];
  const series = [
    { label: "Read", color: colors.receive, values: name ? past.of("read", name) : [] },
    { label: "Write", color: colors.send, values: name ? past.of("write", name) : [] },
  ];
  return (
    <Part
      title="Drives"
      className={className}
      more={
        <div className="flex flex-wrap items-center gap-4">
          <Legend series={series} />
          <Which label="Drive" value={name} names={names} onChange={setChosen} />
        </div>
      }
    >
      <TimeChart label={`Disk throughput of ${name ?? "the drives"}`} series={series} from={past.from} step={past.step} format={(v) => perSecond(v)} empty={past.empty} />
    </Part>
  );
}

function PacketGraph({ past, h, className }: { past: Past; h: Hardware; className: string }) {
  const [chosen, setChosen] = useState("");
  const names = h.ports.map((p) => p.name);
  const config = useDraft().data?.config;
  const name = names.includes(chosen) ? chosen : (h.ports.find((p) => p.up)?.name ?? names[0]);
  return (
    <Part title="Packets per second" className={className} more={<Which label="Port" value={name} names={names} options={config && ports(config, h.ports)} onChange={setChosen} />}>
      <TimeChart label={`Packets of ${name ?? "the ports"}`} series={name ? [{ label: "Received and sent", color: colors.plain, values: past.of("packets", name) }] : []} from={past.from} step={past.step} format={count} empty={past.empty} />
    </Part>
  );
}

const flowControls: Record<NonNullable<Port["flowControl"]>, string> = { off: "off", on: "on", receive: "receive only", send: "send only" };
const linkOf = (p: Port) => (!p.up ? "no link" : p.megabits ? (p.megabits >= 1000 ? `${p.megabits / 1000} Gbit/s` : `${p.megabits} Mbit/s`) : "up");
const attention = (h: Hardware, part: Hardware["problems"][number]["part"], name?: string) => h.problems.some((p) => p.part === part && (!name || p.name === name));

/** The one closest to its limit, or else the processor. */
function hottest(h: Hardware) {
  const near = h.temperatures.filter((t) => t.limit).sort((a, b) => a.limit! - a.celsius - (b.limit! - b.celsius))[0];
  return near?.hot ? near : (h.temperatures.find((t) => t.of === "processor") ?? near ?? h.temperatures[0]);
}

function Summary({ h, past }: { h: Hardware; past: Past }) {
  const heat = hottest(h);
  const fullest = [...h.fileSystems].sort((a, b) => b.used / b.size - a.used / a.size)[0];
  const share = fullest && fullest.size > 0 ? fullest.used / fullest.size : undefined;
  const order: Drive["health"][] = ["failing", "warning", "unknown", "good"];
  const worst = [...h.drives].sort((a, b) => order.indexOf(a.health) - order.indexOf(b.health))[0];
  const up = h.ports.filter((p) => p.up);
  const lost = h.ports.reduce((a, p) => a + p.damaged + p.missed, 0);
  const watts = h.readings.find((r) => r.unit === "watt");
  const m = h.machine;
  return (
    <div className="grid gap-3 lg:grid-cols-12">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:col-span-12 xl:grid-cols-6">
        <Tile label="CPU" value={percent(h.processor.percent)} about={h.processor.megahertz ? `at ${(h.processor.megahertz / 1000).toFixed(1)} GHz` : `${h.processor.threads.length} threads`} to="/hardware?part=processor">
          <Spark values={past.of("processor", "all")} top={100} />
        </Tile>
        <Tile label="Memory" value={percent((100 * h.memory.used) / h.memory.total)} about={`of ${bytes(h.memory.total)}`} share={h.memory.used / h.memory.total} to="/hardware?part=processor">
          <Spark values={past.of("memory", "used")} top={100} />
        </Tile>
        <Tile label="Temperature" value={degrees(heat?.celsius)} about={heat ? <>{heat.hot && <Tag tone="bad">too hot</Tag>} {heat.name}</> : "no sensor"} to="/hardware?part=sensors">
          <Spark values={heat ? past.of("temperature", heat.name) : []} top={100} />
        </Tile>
        <Tile label="Fans and power" value={h.fans[0] ? `${count(h.fans[0].rpm)} rpm` : watts ? `${watts.value.toFixed(1)} W` : "—"} about={h.fans[0] ? (watts ? `${watts.value.toFixed(0)} W` : h.fans[0].name) : watts ? watts.name : "no sensor"} to="/hardware?part=sensors">
          <Spark values={h.fans[0] ? past.of("fan", h.fans[0].name) : watts ? past.of("power", watts.name) : []} />
        </Tile>
        <Tile label="Drives" value={share === undefined ? "—" : `${Math.round(100 * share)}%`} share={share} about={fullest && `full, ${bytes(Math.max(0, fullest.size - fullest.used))} free`} to="/hardware?part=drives">
          <p className={`h-6 truncate text-xs ${worst?.health === "failing" ? "text-bad" : worst?.health === "warning" ? "text-warn" : "text-soft"}`}>{worst && `${worst.name}: health ${healths[worst.health].label}`}</p>
        </Tile>
        <Tile label="Network adapters" value={`${up.length} of ${h.ports.length} up`} to="/hardware?part=ports">
          <p className="h-6 truncate text-xs text-soft">{lost ? `${count(lost)} packets lost` : "no packets lost"}</p>
        </Tile>
      </div>
      <ProcessorGraph past={past} className="h-56 lg:col-span-6" />
      <TemperatureGraph past={past} h={h} className="h-56 lg:col-span-6" />
      <PacketGraph past={past} h={h} className="h-56 lg:col-span-4" />
      <DriveGraph past={past} h={h} className="h-56 lg:col-span-4" />
      <Part title="System" className="lg:col-span-4">
        <Facts
          rows={[
            ["Model", [m.vendor, m.product].filter(Boolean).join(" ") || (m.virtual ? "Virtual machine" : undefined)],
            ["CPU", h.processor.model],
            ["Serial number", m.serial],
            ["BIOS", [m.firmware, m.firmwareDate].filter(Boolean).join(", ")],
            ["Secure Boot", m.secureBoot === undefined ? undefined : m.secureBoot ? "on" : "off"],
            ["Linux", m.kernel],
          ]}
        />
      </Part>
    </div>
  );
}

function ProcessorView({ h, past }: { h: Hardware; past: Past }) {
  const p = h.processor;
  const m = h.memory;
  return (
    <div className="grid gap-3 lg:grid-cols-12">
      <ProcessorGraph past={past} className="min-h-56 lg:col-span-8" />
      <Part title="CPU" className="lg:col-span-4">
        <Facts
          rows={[
            ["Model", p.model],
            ["Cores", [p.cores && `${p.cores} cores`, `${p.threads.length} threads`].filter(Boolean).join(", ")],
            ["Clock", p.megahertz ? `${count(p.megahertz)} MHz${p.maxMegahertz ? ` of at most ${count(p.maxMegahertz)}` : ""}` : undefined],
            ["Load", p.load.map((v) => v.toFixed(2)).join(", ")],
            ["Used for", p.percent === undefined ? undefined : `programs ${percent(p.programs)}, Linux ${percent(p.system)}, packets ${percent(p.network)}`],
            ["I/O wait", percent(p.waiting)],
            ["Thermal throttling", p.throttled === undefined ? undefined : `${count(p.throttled)} times`],
            ["Packets dropped", count(p.dropped)],
          ]}
        />
      </Part>
      <Part title="Per thread" className="lg:col-span-8" more={<Legend series={[{ label: "Usage", color: colors.receive }, { label: "Packet processing", color: colors.send }]} />}>
        <ul className="grid grid-cols-2 gap-x-6 gap-y-2 px-4 py-3 text-xs sm:grid-cols-3 xl:grid-cols-4">
          {p.threads.map((t) => (
            <li key={t.number} className="grid grid-cols-[1.5rem_minmax(0,1fr)_2.25rem] items-center gap-2 tabular-nums" title={t.megahertz ? `${count(t.megahertz)} MHz` : undefined}>
              <span className="text-soft">{t.number}</span>
              <Meter value={t.percent ?? 0} second={t.network} />
              <span className="text-right">{percent(t.percent)}</span>
            </li>
          ))}
        </ul>
      </Part>
      <Part title="Memory" className="lg:col-span-4">
        <Facts
          rows={[
            ["Used", `${bytes(m.used)} of ${bytes(m.total)}`],
            ["Page cache", `${bytes(m.cache)}, free when needed`],
            ["Free", bytes(m.free)],
            ["Swap", m.swapTotal ? `${bytes(m.swapUsed)} of ${bytes(m.swapTotal)}` : undefined],
            ["ECC errors", m.corrected === undefined ? undefined : `${count(m.corrected)} corrected, ${count(m.uncorrected)} not corrected`],
            ...m.modules.map((x): [string, ReactNode] => [x.slot, [`${x.size / 2 ** 30} GiB`, x.type, x.megatransfers && `${x.megatransfers} MT/s`, x.vendor, x.part].filter(Boolean).join(", ")]),
          ]}
        />
      </Part>
      <Part title="Top processes" className="lg:col-span-12">
        <Table head={["Process", "Uptime", "CPU", "Memory"]} empty="Loading…">
          {h.processes.map((x) => (
            <tr key={x.name}>
              <Cell className="font-mono text-xs">{x.name}</Cell>
              <Cell className="tabular-nums">{x.count}</Cell>
              <Cell className="tabular-nums">{some(x.percent, "%", 1)}</Cell>
              <Cell className="tabular-nums">{bytes(x.memory)}</Cell>
            </tr>
          ))}
        </Table>
      </Part>
    </div>
  );
}

function Sensors({ h, past }: { h: Hardware; past: Past }) {
  const others = h.fans.length + h.readings.length > 0 || (h.noFans && !h.machine.virtual);
  return (
    <div className="grid gap-3 lg:grid-cols-12">
      <Part title="Temperatures" className={others ? "lg:col-span-7" : "lg:col-span-12"}>
        <Table head={["Sensor", "Now", "Limit", "Maximum"]} empty="This machine has no sensors that Linux can read. Virtual machines never have.">
          {h.temperatures.map((t) => (
            <tr key={t.name}>
              <Cell>{t.name}</Cell>
              <Cell className="whitespace-nowrap tabular-nums">
                {t.celsius.toFixed(1)} °C {t.hot && <Tag tone="bad">overheating</Tag>}
              </Cell>
              <Cell className="whitespace-nowrap tabular-nums">{degrees(t.limit)}</Cell>
              <Cell className="w-48">
                <Spark values={past.of("temperature", t.name)} top={Math.max(100, t.limit ?? 0)} />
              </Cell>
            </tr>
          ))}
        </Table>
      </Part>
      {others && (
        <Part title="Fans, power and voltage" className="lg:col-span-5">
          <Table head={["Sensor", "Now", "Maximum"]} empty="">
            {[
              ...h.fans.map((f) => (
                <tr key={`fan ${f.name}`}>
                  <Cell>{f.name}</Cell>
                  <Cell className="whitespace-nowrap tabular-nums">
                    {count(f.rpm)} rpm {f.stopped && <Tag tone={attention(h, "fan", f.name) ? "bad" : "plain"}>stopped</Tag>}
                  </Cell>
                  <Cell className="w-40">
                    <Spark values={past.of("fan", f.name)} />
                  </Cell>
                </tr>
              )),
              ...h.readings.map((r) => (
                <tr key={`${r.unit} ${r.name}`}>
                  <Cell>{r.name}</Cell>
                  <Cell className="whitespace-nowrap tabular-nums">{r.unit === "watt" ? `${r.value.toFixed(1)} W` : `${r.value.toFixed(2)} V`}</Cell>
                  <Cell className="w-40">{r.unit === "watt" && <Spark values={past.of("power", r.name)} />}</Cell>
                </tr>
              )),
            ]}
          </Table>
          {h.noFans && (
            <div className="space-y-1 p-4 text-sm text-soft">
              <p>{h.noFans}</p>
              {h.sensorChips.length > 0 && <p>Chips with sensors: {h.sensorChips.join(", ")}</p>}
              {h.sensorDrivers.length > 0 && <p>Drivers tried: {h.sensorDrivers.map((d) => `${d.name} (${d.loaded ? "loaded" : d.error})`).join(", ")}</p>}
            </div>
          )}
        </Part>
      )}
    </div>
  );
}

function DrivesView({ h, past }: { h: Hardware; past: Past }) {
  return (
    <div className="grid gap-3 lg:grid-cols-12">
      <Part title="Health" className="lg:col-span-12" more={<Link to="/drives" className="text-xs">Mirror or replace a drive</Link>}>
        <Table head={["Drive", "Health", "Wear (percentage used)", "Data written (TBW)", "Power-on hours", "Temperature", "Read", "Write", "Usage"]} empty="No drives.">
          {h.drives.map((d) => (
            <tr key={d.name}>
              <Cell>
                <span className="font-mono font-medium">{d.name}</span>
                <p className="text-xs text-soft">{[d.model, kinds[d.kind], bytes(d.size), d.serial, d.firmware && `firmware ${d.firmware}`].filter(Boolean).join(", ")}</p>
              </Cell>
              <Cell>
                <span title={d.checked && `Asked ${when(d.checked)}`}>
                  <Tag tone={healths[d.health].tone}>{healths[d.health].label}</Tag>
                </span>
                {d.reasons.map((r) => (
                  <p key={r} className="mt-1 text-xs text-soft">
                    {r}
                  </p>
                ))}
              </Cell>
              <Cell className="tabular-nums">{percent(d.wearPercent)}</Cell>
              <Cell className="whitespace-nowrap tabular-nums">{d.writtenBytes === undefined ? "—" : bytes(d.writtenBytes)}</Cell>
              <Cell className="whitespace-nowrap tabular-nums">
                {d.hours === undefined ? "—" : duration(d.hours * 3600)}
                {d.starts !== undefined && <p className="text-xs text-soft">{count(d.starts)} starts</p>}
              </Cell>
              <Cell className="whitespace-nowrap tabular-nums">{degrees(d.celsius)}</Cell>
              <Cell className="whitespace-nowrap tabular-nums">{perSecond(d.readBytesPerSecond)}</Cell>
              <Cell className="whitespace-nowrap tabular-nums">{perSecond(d.writeBytesPerSecond)}</Cell>
              <Cell className="tabular-nums">{percent(d.busyPercent)}</Cell>
            </tr>
          ))}
        </Table>
      </Part>
      <Part title="Space" className="lg:col-span-7">
        <Table head={["Used for", "Mounted on", "Full", "Free", "Size"]} empty="Nothing found.">
          {h.fileSystems.map((f) => {
            const full = f.size > 0 ? (100 * f.used) / f.size : 0;
            return (
              <tr key={f.device}>
                <Cell className="font-mono text-xs">{f.path}</Cell>
                <Cell className="font-mono text-xs">
                  {f.device}, {f.type}
                </Cell>
                <Cell className="w-52">
                  <span className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-2 tabular-nums">
                    <Meter value={full} />
                    <span>
                      {percent(full)} {full > 90 && <Tag tone="bad">almost full</Tag>}
                    </span>
                  </span>
                </Cell>
                <Cell className="whitespace-nowrap tabular-nums">{bytes(Math.max(0, f.size - f.used))}</Cell>
                <Cell className="whitespace-nowrap tabular-nums">{bytes(f.size)}</Cell>
              </tr>
            );
          })}
        </Table>
      </Part>
      <DriveGraph past={past} h={h} className="h-64 lg:col-span-5" />
    </div>
  );
}

function Ports({ h, past }: { h: Hardware; past: Past }) {
  const light = (v: number | undefined) => some(v, " dBm", 1);
  const modules = h.ports.filter((p) => p.module);
  return (
    <div className="space-y-3">
      <Part title="Ports" about={{ doc: "hardware#network-cards", text: "Counters of each network port since the last start.\n- CRC errors: damaged frames, usually a bad cable or transceiver\n- RX missed: the firewall was too busy to take them\n- Dropped: mostly protocols that nobody here uses, which is normal\n- Link flaps: how often the link went down" }}>
        <Table head={["Port", "Link", "MTU", "Flow control", "Adapter", "RX", "TX", "CRC errors", "RX missed", "Dropped", "Link flaps"]} empty="No network cards.">
          {h.ports.map((p) => (
            <tr key={p.name}>
              <Cell>
                <div className="flex items-center gap-2.5">
                  <PortIcon kind={p.kind} up={p.up} width={30} />
                  <div>
                    <span className="font-mono font-medium">{p.name}</span>
                    <p className="font-mono text-xs text-soft">{p.mac}</p>
                  </div>
                </div>
              </Cell>
              <Cell className="whitespace-nowrap">
                <Tag tone={p.halfDuplex ? "warn" : p.up ? "good" : "plain"}>{p.halfDuplex ? `${linkOf(p)}, half duplex` : linkOf(p)}</Tag>
              </Cell>
              <Cell className="whitespace-nowrap tabular-nums">
                {p.mtu ?? "—"}
                {p.mtuMax && <p className="text-xs text-soft">max {p.mtuMax}</p>}
              </Cell>
              <Cell className="whitespace-nowrap">{p.flowControl ? flowControls[p.flowControl] : "—"}</Cell>
              <Cell className="min-w-72">
                {[p.vendor, p.model].filter(Boolean).join(" ") || "—"}
                <p className="text-xs text-soft">
                  {[p.driver && `driver ${p.driver}`, p.firmware && `firmware ${p.firmware}`, `${p.queues} ${p.queues === 1 ? "queue" : "queues"}`, p.slot && `slot ${p.slot}${p.slotMax && p.slotMax !== p.slot ? ` of ${p.slotMax}` : ""}`].filter(Boolean).join(", ")}
                </p>
              </Cell>
              <Cell className="whitespace-nowrap tabular-nums">
                {p.receiveBitsPerSecond === undefined ? "—" : rate(p.receiveBitsPerSecond)}
                <p className="text-xs text-soft">{count(p.receivePacketsPerSecond)} packets/s</p>
              </Cell>
              <Cell className="whitespace-nowrap tabular-nums">
                {p.sendBitsPerSecond === undefined ? "—" : rate(p.sendBitsPerSecond)}
                <p className="text-xs text-soft">{count(p.sendPacketsPerSecond)} packets/s</p>
              </Cell>
              <Cell className="whitespace-nowrap tabular-nums">
                {count(p.damaged)} {attention(h, "port", p.name) && <Tag tone="warn">check</Tag>}
              </Cell>
              <Cell className="tabular-nums">{count(p.missed)}</Cell>
              <Cell className="tabular-nums">{count(p.dropped)}</Cell>
              <Cell className="tabular-nums">{count(p.linkLosses)}</Cell>
            </tr>
          ))}
        </Table>
      </Part>
      <PacketGraph past={past} h={h} className="h-56" />
      {modules.length > 0 && (
        <Part title="Transceivers (SFP)">
          <Table head={["Port", "Transceiver", "Serial number", "Temperature", "RX power", "TX power", "Voltage"]} empty="">
            {modules.map((p) => {
              const x = p.module!;
              const weak = p.up && x.receiveDbm !== undefined && x.receiveLowDbm !== undefined && x.receiveDbm < x.receiveLowDbm;
              return (
                <tr key={p.name}>
                  <Cell className="font-mono font-medium">{p.name}</Cell>
                  <Cell>{[x.vendor, x.part].filter(Boolean).join(" ") || "—"}</Cell>
                  <Cell className="font-mono text-xs">{x.serial ?? "—"}</Cell>
                  <Cell className="tabular-nums">{degrees(x.celsius)}</Cell>
                  <Cell className="tabular-nums">
                    {light(x.receiveDbm)} {weak && <Tag tone="warn">low signal</Tag>}
                  </Cell>
                  <Cell className="tabular-nums">{light(x.sendDbm)}</Cell>
                  <Cell className="tabular-nums">{some(x.volts, " V", 2)}</Cell>
                </tr>
              );
            })}
          </Table>
        </Part>
      )}
    </div>
  );
}

type Acceleration = components["schemas"]["HardwareAcceleration"];
const states: Record<Acceleration["state"], { label: string; tone: "good" | "warn" | "plain" }> = {
  active: { label: "active", tone: "good" },
  ready: { label: "ready", tone: "plain" },
  off: { label: "off", tone: "warn" },
  unavailable: { label: "not available", tone: "plain" },
};

/** What makes the firewall faster here, and whether it is in use. */
function AccelerationView() {
  const q = useQuery({ queryKey: ["hardware-acceleration"], queryFn: () => take(client.GET("/status/hardware/acceleration")), refetchInterval: 10_000 });
  return (
    <Part title="Offloads and acceleration" about={texts.acceleration}>
      <Table head={["Acceleration", "State", "Found", "Details"]} empty={q.error?.message ?? "Loading…"}>
        {(q.data ?? []).map((a) => (
          <tr key={a.name}>
            <Cell className="font-medium">{a.title}</Cell>
            <Cell className="whitespace-nowrap">
              <Tag tone={states[a.state].tone}>{states[a.state].label}</Tag>
            </Cell>
            <Cell className="text-sm">{a.found.join(", ") || "—"}</Cell>
            <Cell className="text-sm">{a.text}</Cell>
          </tr>
        ))}
      </Table>
    </Part>
  );
}

/** What is not here is hidden elsewhere, so this says what and why. */
function Capabilities() {
  const { all } = useHardware();
  return (
    <Part title="Hardware capabilities" about={{ doc: "hardware#what-the-firewall-can-do", text: "What the hardware and its drivers support, detected at each start. Pages hide settings for hardware that is not present." }}>
      <Table head={["Capability", "Available", "Found"]} empty="Loading…">
        {all.map((c) => (
          <tr key={c.name}>
            <Cell className="font-medium">{c.title}</Cell>
            <Cell>
              <Tag tone={c.available ? "good" : "plain"}>{c.available ? "yes" : "no"}</Tag>
            </Cell>
            <Cell className="text-sm">{c.available ? c.found.join(", ") || "—" : c.reason}</Cell>
          </tr>
        ))}
      </Table>
    </Part>
  );
}

const views: Record<View, (p: { h: Hardware; past: Past }) => ReactNode> = { summary: Summary, processor: ProcessorView, sensors: Sensors, drives: DrivesView, ports: Ports, acceleration: AccelerationView, capabilities: Capabilities };

export function HardwarePage() {
  const [params, setParams] = useSearchParams();
  const [range, setRange] = useState(storedRange);
  const live = useQuery({ queryKey: ["hardware"], queryFn: () => take(client.GET("/status/hardware")), refetchInterval: 3000 });
  const past = useHardwareHistory(range);
  const view = parts.find((p) => p.value === params.get("part"))?.value ?? "summary";
  const Now = views[view];
  const h = live.data;
  const { missing } = useHardware();
  const error = live.error ?? past.error;
  return (
    <>
      <PageHead title="Hardware" />
      <div className="mb-3 flex flex-wrap justify-between gap-3">
        <Choice label="Component" value={view} options={[...parts]} onChange={(v) => setParams(v === "summary" ? {} : { part: v }, { replace: true })} />
        {view !== "capabilities" && view !== "acceleration" && (
          <Choice
            label="Time range"
            value={range}
            options={ranges}
            onChange={(v) => {
              setRange(v);
              storeRange(v);
            }}
          />
        )}
      </div>
      <div className="mb-3 space-y-2 empty:hidden">
        {error && <Notice tone="bad">{error.message}</Notice>}
        <Missing list={missing} />
        {h?.problems.map((p) => (
          <Notice key={p.text} tone={p.severe ? "bad" : "warn"}>
            {p.text}
          </Notice>
        ))}
      </div>
      {h ? <div className={`transition-opacity ${past.old ? "opacity-60" : ""}`}><Now h={h} past={past} /></div> : !error && <p className="text-soft">Loading…</p>}
    </>
  );
}
