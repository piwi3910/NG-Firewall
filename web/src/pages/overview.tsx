import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { Link, useNavigate } from "react-router";
import { client, take, useDraft, useInterfaces, useStatus } from "../api";
import { colors, Legend, Ranking, Spark, TimeChart } from "../charts";
import { logPage, word } from "../search";
import { Cell, Choice, Notice, PageHead, Panel, Table, Tag, bits, bytes, duration, rate, when } from "../ui";
import { Result } from "./log";

/** Bytes per second for each interface, from two readings. */
function useRates() {
  const { data, dataUpdatedAt } = useInterfaces();
  const last = useRef<{ at: number; seen: Map<string, [number, number]> }>(undefined);
  const [rates, setRates] = useState(new Map<string, [number, number]>());
  useEffect(() => {
    if (!data) return;
    const seen = new Map(data.map((i): [string, [number, number]] => [i.name, [i.rxBytes, i.txBytes]]));
    const before = last.current;
    if (before && dataUpdatedAt > before.at) {
      const s = (dataUpdatedAt - before.at) / 1000;
      setRates(new Map([...seen].flatMap(([n, [rx, tx]]) => {
        const old = before.seen.get(n);
        return old ? [[n, [Math.max(0, rx - old[0]) / s, Math.max(0, tx - old[1]) / s]]] : [];
      })));
    }
    last.current = { at: dataUpdatedAt, seen };
  }, [data, dataUpdatedAt]);
  return { interfaces: data ?? [], rates };
}

type Link = "up" | "down" | "all";
const none = "\n"; // no zone can have this name
const key = "ngfw-traffic-link";
const stored = (): Link => {
  try {
    const v = localStorage.getItem(key);
    return v === "down" || v === "all" ? v : "up";
  } catch {
    return "up"; // the browser refuses storage
  }
};

function Traffic() {
  const draft = useDraft();
  const { interfaces, rates } = useRates();
  const [link, setLink] = useState(stored);
  const [zone, setZone] = useState("");
  const [search, setSearch] = useState("");
  const zones = draft.data?.config.zones ?? [];
  const zoneOf = (name: string) => zones.find((z) => z.interfaces.includes(name))?.name;
  const choose = (v: Link) => {
    setLink(v);
    try {
      localStorage.setItem(key, v);
    } catch {
      // It lasts until the page is loaded again.
    }
  };
  const words = search.trim().toLowerCase();
  const found = interfaces.filter((i) => (!zone || (zoneOf(i.name) ?? none) === zone) && [i.name, i.mac, ...i.addresses].some((x) => x.toLowerCase().includes(words)));
  const up = found.filter((i) => i.up);
  const down = found.filter((i) => !i.up);
  const shown = link === "all" ? found : link === "up" ? up : down;
  // A port in a zone should have a link, so say when it has none.
  const missing = down.filter((i) => zoneOf(i.name));
  return (
    <Panel title="Interfaces">
      <div className="flex flex-wrap items-center gap-3 border-b border-line px-4 py-2">
        <Choice
          label="Show interfaces"
          value={link}
          onChange={choose}
          options={[
            { value: "up", label: "Connected", count: up.length },
            { value: "down", label: "Not connected", count: down.length },
            { value: "all", label: "All", count: found.length },
          ]}
        />
        <select aria-label="Zone" className="field w-auto max-md:w-full" value={zone} onChange={(e) => setZone(e.target.value)}>
          <option value="">All zones</option>
          {zones.map((z) => (
            <option key={z.name} value={z.name}>
              {z.name}
            </option>
          ))}
          <option value={none}>In no zone</option>
        </select>
        <input aria-label="Search interfaces" type="search" className="field min-w-48 flex-1" placeholder="Name or address" value={search} onChange={(e) => setSearch(e.target.value)} />
      </div>
      <Table filtered head={["Interface", "Zone", "Link", "Addresses", "Receiving", "Sending", "Received", "Sent"]} empty={zone || words ? "Nothing matches." : link === "up" ? "No interface is connected." : link === "down" ? "All interfaces are connected." : "No interfaces."}>
        {shown.map((i) => (
          <tr key={i.name}>
            <Cell>
              <span className="font-mono font-medium">{i.name}</span>
            </Cell>
            <Cell>{zoneOf(i.name)}</Cell>
            <Cell>
              <Tag tone={i.up ? "good" : "plain"}>{i.up ? (i.speedMbps ? `${i.speedMbps} Mbit/s` : "up") : "down"}</Tag>
            </Cell>
            <Cell className="font-mono text-xs">{i.addresses.filter((a) => !a.startsWith("fe80")).map((a) => <div key={a}>{a}</div>)}</Cell>
            <Cell className="whitespace-nowrap tabular-nums">{bits(rates.get(i.name)?.[0])}</Cell>
            <Cell className="whitespace-nowrap tabular-nums">{bits(rates.get(i.name)?.[1])}</Cell>
            <Cell className="whitespace-nowrap tabular-nums">{bytes(i.rxBytes)}</Cell>
            <Cell className="whitespace-nowrap tabular-nums">{bytes(i.txBytes)}</Cell>
          </tr>
        ))}
      </Table>
      {link === "up" && missing.length > 0 && (
        <p className="border-t border-line px-5 py-3 text-sm text-soft">Not connected, but in a zone: {missing.map((i) => `${i.name} (${zoneOf(i.name)})`).join(", ")}</p>
      )}
    </Panel>
  );
}

export type Range = "hour" | "day" | "week" | "month";
export const ranges: { value: Range; label: string; /** Minutes, for the log. */ back: string }[] = [
  { value: "hour", label: "Hour", back: "60" },
  { value: "day", label: "Day", back: "1440" },
  { value: "week", label: "Week", back: "10080" },
  { value: "month", label: "Month", back: "44640" },
];
const rangeKey = "ngfw-overview-range";
export const storedRange = (): Range => {
  try {
    return ranges.find((r) => r.value === localStorage.getItem(rangeKey))?.value ?? "hour";
  } catch {
    return "hour";
  }
};

export const storeRange = (v: Range) => {
  try {
    localStorage.setItem(rangeKey, v);
  } catch {
    // It lasts until the page is loaded again.
  }
};

/** Joins neighbours, so a graph of bars has no more of them than there is room for. */
function joined(values: number[], by: number, perMinute: number) {
  const out: number[] = [];
  for (let end = values.length; end > 0; end -= by) {
    const part = values.slice(Math.max(0, end - by), end).filter((v) => v >= 0);
    out.unshift(part.length ? Math.round(part.reduce((a, v) => a + v, 0) * perMinute) : -1);
  }
  return out;
}

/** The newest value. The step that just began can have none yet. */
const last = (v: number[]) => v.slice(-3).findLast((x) => x >= 0) ?? -1;
const whole = (v: number) => (v >= 10_000 ? `${Math.round(v / 1000).toLocaleString()} k` : Math.round(v).toLocaleString());

export function Tile({ label, value, about, share, children, to }: { label: string; value: string; about?: ReactNode; /** From 0 to 1, to warn. */ share?: number; children?: ReactNode; to?: string }) {
  const full = share !== undefined && share > 0.9;
  return (
    <section className="az-card relative min-w-0 px-4 pt-2.5 pb-2">
      <h2 className="text-xs text-soft">
        {to ? (
          <Link to={to} className="text-soft! after:absolute after:inset-0 hover:underline">
            {label}
          </Link>
        ) : (
          label
        )}
      </h2>
      <p className="mt-0.5 flex items-baseline gap-2 text-lg font-semibold tracking-[-0.02em] whitespace-nowrap tabular-nums">
        {value} {full && <Tag tone="bad">almost full</Tag>}
        <span className="truncate text-xs font-normal tracking-normal text-soft">{about}</span>
      </p>
      <div className="mt-1">{children}</div>
    </section>
  );
}

export function Part({ title, children, more, className = "" }: { title: string; children: ReactNode; more?: ReactNode; className?: string }) {
  return (
    <section className={`az-card flex min-w-0 flex-col ${className}`}>
      <header className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 border-b border-line px-4 py-2">
        <h2 className="text-sm font-semibold">{title}</h2>
        {more}
      </header>
      <div className="min-h-0 flex-1">{children}</div>
    </section>
  );
}

export function Overview() {
  const go = useNavigate();
  const status = useStatus();
  const draft = useDraft();
  const interfaces = useInterfaces().data ?? [];
  const [range, setRange] = useState(storedRange);
  const [port, setPort] = useState("");
  const every = range === "hour" ? 10_000 : 60_000;
  const past = useQuery({ queryKey: ["measurements", range], queryFn: () => take(client.GET("/status/history", { params: { query: { range } } })), refetchInterval: every, placeholderData: keepPreviousData });
  const usage = useQuery({ queryKey: ["usage", range], queryFn: () => take(client.GET("/status/usage", { params: { query: { range } } })), refetchInterval: 30_000, placeholderData: keepPreviousData });
  const stopped = useQuery({ queryKey: ["events", "stopped"], queryFn: () => take(client.GET("/events", { params: { query: { search: "action:blocked", limit: 8 } } })), refetchInterval: 5000 });
  // Asking often would make the firewall measure more often.
  const machine = useQuery({ queryKey: ["hardware-problems"], queryFn: () => take(client.GET("/status/hardware")), refetchInterval: 60_000 });
  const s = status.data;
  if (!s) return <p className="text-soft">{status.error?.message ?? "Loading…"}</p>;
  const m = past.data;
  const back = ranges.find((r) => r.value === range)!.back;
  const zones = draft.data?.config.zones ?? [];
  // The line to the internet says most. Without a guess, take the busiest.
  const busiest = [...(m?.interfaces ?? [])].sort((a, b) => Math.max(...b.receive) - Math.max(...a.receive))[0]?.name;
  const outside = m?.interfaces.find((i) => zones.some((z) => /^(outside|wan|internet)$/i.test(z.name) && z.interfaces.includes(i.name)))?.name;
  const chosen = m?.interfaces.find((i) => i.name === (port || outside || busiest));
  const from = Date.parse(m?.from ?? "") || 0;
  const step = (m?.stepSeconds ?? 1) * 1000;
  const points = m?.log.allowed.length || m?.log.blocked.length || 0;
  const by = Math.max(1, Math.ceil(points / 45));
  const minutes = step / 60_000;
  const log = m && [
    { label: "Blocked", color: colors.stopped, values: joined(m.log.blocked, by, minutes) },
    { label: "Allowed and logged", color: colors.receive, values: joined(m.log.allowed, by, minutes) },
  ];
  const barStep = step * by;
  const barsFrom = from + points * step - (log?.[0]?.values.length ?? 0) * barStep;
  const total = (v: { receivedBytes: number; sentBytes: number }) => v.receivedBytes + v.sentBytes;
  const ranked = (list: NonNullable<typeof usage.data>["devices"] | undefined, field: string) =>
    (list ?? []).slice(0, 7).map((x) => {
      const [, port] = /^\S+ (\d+)$/.exec(x.key) ?? [];
      return {
        key: x.key,
        label: x.name ?? <span className="font-mono text-xs">{x.key}</span>,
        value: total(x),
        text: bytes(total(x)),
        title: `${x.key}: ${bytes(x.receivedBytes)} received, ${bytes(x.sentBytes)} sent`,
        hint: "Shows it in the log",
        to: () => void go(logPage(port ? word("port", port) : word(field, x.key), back)),
      };
    });
  const measured = "Nothing measured yet. It takes a minute after the start.";
  const processor = last(m?.machine.processor ?? []);
  const warmth = last(m?.machine.temperature ?? []);
  const blocked = (m?.log.blocked ?? []).filter((v) => v >= 0).reduce((a, v) => a + v, 0) * minutes;
  return (
    <>
      <PageHead title={s.hostname} about={`NG Firewall ${s.softwareVersion}, running for ${duration(s.uptimeSeconds)}`}>
        <Choice
          label="How far back"
          value={range}
          options={ranges}
          onChange={(v) => {
            setRange(v);
            storeRange(v);
          }}
        />
      </PageHead>
      <div className="mb-3 space-y-2 empty:hidden">
        {(status.error ?? past.error) && <Notice tone="bad">{(status.error ?? past.error)?.message}</Notice>}
        {s.fault && <Notice tone="bad">The running configuration is not fully in force: {s.fault}</Notice>}
        {s.notice && <Notice tone="warn">{s.notice}</Notice>}
        {machine.data?.problems.map((p) => (
          <Notice key={p.text} tone={p.severe ? "bad" : "warn"}>
            <span>
              {p.text}. <Link to="/hardware">Hardware</Link>
            </span>
          </Notice>
        ))}
        {interfaces.filter((i) => i.problem).map((i) => (
          <Notice key={i.name} tone="warn">{i.name}: {i.problem}</Notice>
        ))}
      </div>
      <div className={`grid gap-3 transition-opacity lg:grid-cols-12 ${past.isPlaceholderData ? "opacity-60" : ""}`}>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:col-span-12 xl:grid-cols-6">
          <Tile label="Processor" value={processor < 0 ? "—" : `${Math.round(processor)}%`} about={`load ${s.load.toFixed(2)} on ${s.cpuCount} cores`} share={processor / 100} to="/hardware?part=processor">
            <Spark values={m?.machine.processor ?? []} top={100} />
          </Tile>
          <Tile label="Memory" value={`${Math.round((100 * s.memoryUsed) / s.memoryTotal)}%`} about={`${bytes(s.memoryUsed)} of ${bytes(s.memoryTotal)}`} share={s.memoryUsed / s.memoryTotal} to="/hardware?part=processor">
            <Spark values={m?.machine.memory ?? []} top={100} />
          </Tile>
          <Tile label="Connections" value={s.connections.toLocaleString()} about={`of ${s.connectionsMax.toLocaleString()}`} share={s.connections / s.connectionsMax} to="/live">
            <Spark values={m?.machine.connections ?? []} />
          </Tile>
          <Tile label="Temperature" value={warmth < 0 ? "—" : `${Math.round(warmth)} °C`} about={warmth < 0 ? "no sensor" : "of the processor"} to="/hardware?part=sensors">
            <Spark values={m?.machine.temperature ?? []} top={100} />
          </Tile>
          <Tile label="Blocked" value={whole(blocked)} about={`in the last ${range}`} to={logPage("action:blocked", back)}>
            <Spark values={m?.log.blocked ?? []} color={colors.stopped} />
          </Tile>
          <Tile label="Configuration" value={`Version ${s.version.version}`} to="/history">
            <p className="h-6 truncate text-xs text-soft">
              {s.version.user}, {when(s.version.time)}
            </p>
          </Tile>
        </div>
        <Part
          title="Traffic"
          className="h-64 lg:col-span-7"
          more={
            <div className="flex flex-wrap items-center gap-4">
              <Legend series={[{ label: "Receiving", color: colors.receive }, { label: "Sending", color: colors.send }]} />
              {!!m?.interfaces.length && (
                <select aria-label="Interface" className="field w-auto! py-1! text-xs!" value={chosen?.name} onChange={(e) => setPort(e.target.value)}>
                  {m.interfaces.map((i) => {
                    const zone = zones.find((z) => z.interfaces.includes(i.name))?.name;
                    return (
                      <option key={i.name} value={i.name}>
                        {i.name}
                        {zone && ` (${zone})`}
                      </option>
                    );
                  })}
                </select>
              )}
            </div>
          }
        >
          <TimeChart
            label={`Traffic of ${chosen?.name ?? "the interfaces"}`}
            series={chosen ? [{ label: "Receiving", color: colors.receive, values: chosen.receive }, { label: "Sending", color: colors.send, values: chosen.send }] : []}
            from={from}
            step={step}
            format={rate}
            empty={past.isPending ? "Loading…" : measured}
          />
        </Part>
        <Part title="Decisions in the log" className="h-64 lg:col-span-5" more={<Legend series={log ?? []} />}>
          <TimeChart bars label="Decisions in the log" series={log ?? []} from={barsFrom} step={barStep} format={whole} empty={past.isPending ? "Loading…" : "Nothing in the log at this time. Policies write to it when their log setting is on."} onPick={(a, b) => void go(`/log?${new URLSearchParams({ from: new Date(a).toISOString(), to: new Date(b).toISOString() })}`)} />
        </Part>
        <Part title="Top devices" className="min-h-60 md:col-span-1 lg:col-span-3" more={<Link to={`/reports?view=devices&range=${range}`} className="text-xs">Report</Link>}>
          <Ranking rows={ranked(usage.data?.devices, "address")} empty={usage.error?.message ?? (usage.isPending ? "Loading…" : measured)} />
        </Part>
        <Part title="Top apps" className="min-h-60 lg:col-span-3" more={<Link to={`/reports?view=apps&range=${range}`} className="text-xs">Report</Link>}>
          <Ranking rows={ranked(usage.data?.apps, "app")} empty={usage.error?.message ?? (usage.isPending ? "Loading…" : measured)} />
        </Part>
        <Part title="Top destinations" className="min-h-60 lg:col-span-3" more={<Link to={`/reports?view=websites&range=${range}`} className="text-xs">Report</Link>}>
          <Ranking rows={ranked(usage.data?.destinations, "address")} empty={usage.error?.message ?? (usage.isPending ? "Loading…" : measured)} />
        </Part>
        <Part title="Blocked just now" className="min-h-60 lg:col-span-3" more={<Link to={logPage("action:blocked")} className="text-xs">Open the log</Link>}>
          {stopped.data?.length ? (
            <ul className="dense py-1">
              {stopped.data.slice(0, 7).map((e) => (
                <li key={e.id}>
                  <Link to={`${logPage("action:blocked")}&event=${e.id}`} className="flex items-center gap-2 px-4 py-[5px] text-xs text-ink-2! no-underline! hover:bg-hover">
                    <span className="shrink-0 text-soft tabular-nums">{new Date(e.time).toLocaleTimeString()}</span>
                    <span className="min-w-0 flex-1 truncate font-mono">
                      {e.source ?? "—"} → {e.service ?? (e.destinationPort ? `${e.destination}:${e.destinationPort}` : (e.destination ?? "—"))}
                    </span>
                    <Result e={e} />
                  </Link>
                </li>
              ))}
            </ul>
          ) : (
            <p className="grid h-full place-items-center px-4 text-center text-sm text-soft">{stopped.error?.message ?? (stopped.isPending ? "Loading…" : "Nothing was blocked.")}</p>
          )}
        </Part>
        <div className="min-w-0 lg:col-span-12">
          <Traffic />
        </div>
      </div>
    </>
  );
}
