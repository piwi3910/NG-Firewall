import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Building2, Cable, Check as CheckIcon, Cloud, Globe, type LucideIcon, Minus, Shield, Smartphone, TriangleAlert, Waypoints } from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { Link, useNavigate } from "react-router";
import { type Config, client, take, useCluster, useDraft, useHardware, useInterfaces, useStatus } from "./api";
import { type Range, ranges } from "./card";
import { colors, Legend, Meter, Ranking, Ring, type Series, type Share, Spark, TimeChart, useSize } from "./charts";
import { useServer } from "./central";
import type { Card } from "./desk";
import { dollars, many, useAiUsage, useGateway } from "./pages/ai";
import { dnsRange, useDnsActivity } from "./pages/dnsactivity";
import { useFilter } from "./pages/dnsfilter";
import { kinds as deviceKinds, KindIcon, mapPage, systems, titleOf, useFound } from "./pages/found";
import { Result } from "./pages/log";
import { BackendChart, frontendName, type Measure, measures, serverStates, unused, useBalancers, working } from "./pages/loadbalancer";
import { learned, routesPage, NeighborsCard, RoutingTableCard, sourceOf, sources, tableOptions, useRoutes } from "./pages/routes";
import { useSecurityCheck } from "./pages/securitycheck";
import { Select } from "./picker";
import type { Option } from "./making";
import { ports } from "./objects";
import { openAt } from "./policy";
import { pageOfTunnel, publishes, serviceOf } from "./tunnels";
import { PortIcon, portKinds } from "./ports";
import { moment, origins, State, ThreatHours } from "./pages/threatcenter";
import { severities, useIncidents } from "./pages/incidents";
import type { components } from "./schema";
import { enter, scope } from "./scope";
import { logPage, word } from "./search";
import { Cell, Choice, Table, Tag, bits, bytes, duration, rate, when } from "./ui";

type Schemas = components["schemas"];

export type CardProps = { card: Card; range: Range };
type Choices = { key: string; label: string; of: (c: Config) => Option[]; /** What an empty choice means. */ none?: string };

export type Kind = {
  title: string | ((c: Card) => string);
  about: string;
  group: (typeof groups)[number];
  width: number;
  height: number;
  /** The page with more about it. */
  to?: string | ((c: Card, r: Range) => string);
  options?: Choices[];
  /** The time chosen on the dashboard counts for it. */
  ranged?: boolean;
  /** Settings of other entries in the list of cards that are the same kind. */
  also?: Record<string, string>[];
  /** Shows nothing but numbers, so its title stands small above them. */
  small?: boolean;
  Body: (p: CardProps) => ReactNode;
};

export const groups = ["Firewall", "Traffic", "Security", "Network", "Load balancer", "Devices"] as const;

// ---- what several cards need ----

const useMeasured = (range: Range) => useQuery({ queryKey: ["measurements", range], queryFn: () => take(client.GET("/status/history", { params: { query: { range } } })), refetchInterval: range === "hour" ? 10_000 : 60_000, placeholderData: keepPreviousData });
const useUsage = (range: Range, on: boolean) => useQuery({ queryKey: ["usage", range], queryFn: () => take(client.GET("/status/usage", { params: { query: { range } } })), refetchInterval: 30_000, placeholderData: keepPreviousData, enabled: on });
const useReport = (range: Range, by: Schemas["ReportField"], kind?: Schemas["ReportKind"], on = true) =>
  useQuery({ queryKey: ["reports", "card", range, by, kind], queryFn: () => take(client.GET("/reports/traffic", { params: { query: { range, by: [by], kind, limit: 12 } } })), refetchInterval: 60_000, placeholderData: keepPreviousData, enabled: on });
// Asking often would make the firewall measure more often.
const useMachine = () => useQuery({ queryKey: ["hardware-problems"], queryFn: () => take(client.GET("/status/hardware")), refetchInterval: 60_000 });
const useVpn = () => useQuery({ queryKey: ["vpn"], queryFn: () => take(client.GET("/status/vpn")), refetchInterval: 10_000 });
const useSdwan = () => useQuery({ queryKey: ["sdwan"], queryFn: () => take(client.GET("/status/sdwan")), refetchInterval: 10_000 });

const back = (range: Range) => ranges.find((r) => r.value === range)!.back;
const measured = "Nothing measured yet. It takes a minute after the start.";
type Asked = { error: Error | null; isPending: boolean };
/** What an empty card says. */
const why = (q: Asked, empty: string) => q.error?.message ?? (q.isPending ? "Loading…" : empty);

const Empty = ({ children }: { children: ReactNode }) => <p className="grid h-full place-items-center px-4 py-3 text-center text-sm text-soft">{children}</p>;
/** How many lines of this height fit into a card. */
const fits = (card: Card, line: number) => Math.max(1, Math.floor((card.height * 100 - 12 - 38 - 8) / line));

type Line = { key: string; main: ReactNode; about?: ReactNode; end?: ReactNode; to?: string; title?: string };
function Lines({ lines, empty }: { lines: Line[]; empty: string }) {
  if (!lines.length) return <Empty>{empty}</Empty>;
  return (
    <ul className="dense h-full overflow-y-auto py-1">
      {lines.map((l) => {
        const inner = (
          <>
            <span className="min-w-0 flex-1">
              <span className="block truncate text-sm text-ink-2">{l.main}</span>
              {l.about && <span className="block truncate text-xs text-soft">{l.about}</span>}
            </span>
            {l.end && <span className="shrink-0 text-xs text-soft tabular-nums">{l.end}</span>}
          </>
        );
        const look = "flex items-center gap-3 px-4 py-[5px]";
        return (
          <li key={l.key} title={l.title}>
            {l.to ? (
              <Link to={l.to} className={`${look} no-underline! hover:bg-hover`}>
                {inner}
              </Link>
            ) : (
              <span className={look}>{inner}</span>
            )}
          </li>
        );
      })}
    </ul>
  );
}

// ---- numbers ----

/** The newest value. The step that just began can have none yet. */
const last = (v: number[]) => v.slice(-3).findLast((x) => x >= 0) ?? -1;
const whole = (v: number) => (v >= 10_000 ? `${Math.round(v / 1000).toLocaleString()} k` : Math.round(v).toLocaleString());

/** A number with its line, which becomes a graph when the card is taller. */
function Number_({ card, range, value, about, share, values, top, color, format }: CardProps & { value: string; about?: ReactNode; /** From 0 to 1, to warn. */ share?: number; values: number[]; top?: number; color?: string; format: (v: number) => string }) {
  const m = useMeasured(range).data;
  return (
    <div className="flex h-full min-h-0 flex-col">
      <p className="flex items-baseline gap-2 px-4 text-lg leading-6 font-semibold tracking-[-0.02em] whitespace-nowrap tabular-nums">
        {value} {share !== undefined && share > 0.9 && <Tag tone="bad">almost full</Tag>}
        <span className="min-w-0 truncate text-xs font-normal tracking-normal text-soft">{about}</span>
      </p>
      <div className={card.height > 1 ? "min-h-0 flex-1" : "px-4"}>
        {card.height > 1 ? (
          <TimeChart label={String(value)} series={[{ label: "Measured", color: color ?? colors.plain, values }]} from={Date.parse(m?.from ?? "") || 0} step={(m?.stepSeconds ?? 1) * 1000} format={format} empty={measured} />
        ) : (
          <Spark values={values} top={top} color={color} />
        )}
      </div>
    </div>
  );
}
const percent = (v: number) => `${Math.round(v)}%`;

function Processor(p: CardProps) {
  const s = useStatus().data;
  const values = useMeasured(p.range).data?.machine.processor ?? [];
  const now = last(values);
  return <Number_ {...p} value={now < 0 ? "—" : percent(now)} about={s && `load ${s.load.toFixed(2)} on ${s.cpuCount} cores`} share={now / 100} values={values} top={100} format={percent} />;
}
function Memory(p: CardProps) {
  const s = useStatus().data;
  const values = useMeasured(p.range).data?.machine.memory ?? [];
  const share = s ? s.memoryUsed / s.memoryTotal : undefined;
  return <Number_ {...p} value={share === undefined ? "—" : percent(100 * share)} about={s && `${bytes(s.memoryUsed)} of ${bytes(s.memoryTotal)}`} share={share} values={values} top={100} format={percent} />;
}
function Connections(p: CardProps) {
  const s = useStatus().data;
  const values = useMeasured(p.range).data?.machine.connections ?? [];
  return <Number_ {...p} value={s?.connections.toLocaleString() ?? "—"} about={s && `of ${s.connectionsMax.toLocaleString()}`} share={s && s.connections / s.connectionsMax} values={values} format={whole} />;
}
function Temperature(p: CardProps) {
  const values = useMeasured(p.range).data?.machine.temperature ?? [];
  const now = last(values);
  return <Number_ {...p} value={now < 0 ? "—" : `${Math.round(now)} °C`} about={now < 0 ? "no sensor" : "of the processor"} values={values} top={100} format={(v) => `${Math.round(v)} °C`} />;
}
function Blocked(p: CardProps) {
  const m = useMeasured(p.range).data;
  const values = m?.log.blocked ?? [];
  const sum = values.filter((v) => v >= 0).reduce((a, v) => a + v, 0) * ((m?.stepSeconds ?? 60) / 60);
  return <Number_ {...p} value={m ? whole(sum) : "—"} about={`in the last ${p.range}`} values={values} color={colors.stopped} format={(v) => `${whole(v)}/min`} />;
}
function Configuration() {
  const v = useStatus().data?.version;
  return (
    <div className="px-4">
      <p className="text-lg leading-6 font-semibold tracking-[-0.02em] whitespace-nowrap">{v ? `Version ${v.version}` : "—"}</p>
      <p className="truncate text-xs text-soft">{v && `${v.user}, ${when(v.time)}`}</p>
      {v?.comment && <p className="truncate text-xs text-soft">{v.comment}</p>}
    </div>
  );
}

// ---- the firewall itself ----

function System() {
  const s = useStatus();
  const machine = useMachine().data?.machine;
  const zones = useDraft().data?.config.zones ?? [];
  const ports = useInterfaces().data ?? [];
  const outside = ports.find((i) => zones.some((z) => /^(outside|wan|internet)$/i.test(z.name) && z.interfaces.includes(i.name)));
  if (!s.data) return <Empty>{why(s, "")}</Empty>;
  const d = s.data;
  const rows: [string, ReactNode][] = [
    ["Name", <Link key="n" to="/system">{d.hostname}</Link>],
    ["Software", <Link key="s" to="/updates">{d.softwareVersion}</Link>],
    ["Uptime", duration(d.uptimeSeconds)],
    ["Public IP address", outside?.addresses.find((a) => !a.startsWith("fe80"))?.replace(/\/.*/, "") ?? "—"],
    ["Machine", [machine?.vendor, machine?.product].filter(Boolean).join(" ") || d.architecture],
    ["Serial number", machine?.serial ?? "—"],
    ["Linux", machine?.kernel ?? "—"],
  ];
  return (
    <dl className="grid h-full content-start gap-y-1.5 overflow-y-auto px-4 py-3 text-sm">
      {rows.map(([k, v]) => (
        <div key={k} className="flex justify-between gap-4">
          <dt className="shrink-0 text-soft">{k}</dt>
          <dd className="min-w-0 truncate text-right text-ink-2">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

function Space({ card }: CardProps) {
  const h = useMachine();
  const names: Record<string, string> = { "/": "System", "/var/lib/kvguard": "Configuration", "/var/log": "Logs" };
  return (
    <ul className="h-full space-y-2.5 overflow-y-auto px-4 py-3 text-sm">
      {h.data?.fileSystems.slice(0, fits(card, 40)).map((f) => {
        const share = f.used / f.size;
        return (
          <li key={f.path}>
            <span className="flex justify-between gap-3">
              <span className="truncate text-ink-2">{names[f.path] ?? f.path}</span>
              <span className="text-xs whitespace-nowrap text-soft tabular-nums">
                {bytes(f.used)} of {bytes(f.size)} {share > 0.9 && <Tag tone="bad">almost full</Tag>}
              </span>
            </span>
            <span aria-hidden className="mt-1 block h-1.5 rounded-full bg-hover">
              <span className="block h-full rounded-full" style={{ width: `${Math.max(1, 100 * share)}%`, background: share > 0.9 ? "var(--color-bad)" : colors.plain }} />
            </span>
          </li>
        );
      }) ?? <Empty>{why(h, "")}</Empty>}
    </ul>
  );
}

function Alerts({ card }: CardProps) {
  const a = useQuery({ queryKey: ["alert-events"], queryFn: () => take(client.GET("/status/alerts")), refetchInterval: 15_000 });
  return <Lines empty={why(a, "Nothing happened that is worth an alert.")} lines={(a.data ?? []).slice(0, card.height * 6).map((x, i) => ({ key: `${x.time} ${i}`, main: x.message, title: x.message, end: when(x.time), to: "/notifications" }))} />;
}

const moduleTone = { running: "good", starting: "warn", fault: "bad", off: "plain" } as const;
function ModuleList() {
  const m = useQuery({ queryKey: ["modules"], queryFn: () => take(client.GET("/status/modules")), refetchInterval: 15_000 });
  return <Lines empty={why(m, "No modules.")} lines={(m.data ?? []).map((x) => ({ key: x.name, main: x.name, about: x.message ?? x.description, title: x.description, to: "/modules", end: <span className="flex items-center gap-2">{x.memoryBytes ? bytes(x.memoryBytes) : ""} <Tag tone={moduleTone[x.state]}>{x.state}</Tag></span> }))} />;
}

function News() {
  const u = useQuery({ queryKey: ["updates"], queryFn: () => take(client.GET("/status/updates")), refetchInterval: 60_000 });
  const newer = u.data?.parts.filter((p) => p.newer) ?? [];
  return <Lines empty={why(u, u.data?.checked ? `Everything is up to date. Looked ${when(u.data.checked)}.` : "Not looked for updates yet.")} lines={newer.map((p) => ({ key: p.name, main: p.title, about: `${p.version} → ${p.newer}`, to: "/updates", end: p.security ? <Tag tone="warn">security</Tag> : undefined }))} />;
}

// ---- traffic ----

function Traffic({ card, range }: CardProps) {
  const past = useMeasured(range);
  const zones = useDraft().data?.config.zones ?? [];
  const m = past.data;
  // The line to the internet says most. Without a guess, take the busiest.
  const busiest = [...(m?.interfaces ?? [])].sort((a, b) => Math.max(...b.receive) - Math.max(...a.receive))[0]?.name;
  const outside = m?.interfaces.find((i) => zones.some((z) => /^(outside|wan|internet)$/i.test(z.name) && z.interfaces.includes(i.name)))?.name;
  // A managed firewall can lack the one that was chosen for another.
  const of = (name?: string) => m?.interfaces.find((i) => i.name === name);
  const chosen = of(card.options?.interface) ?? of(outside) ?? of(busiest);
  const series: Series[] = chosen ? [{ label: "RX", color: colors.receive, values: chosen.receive }, { label: "TX", color: colors.send, values: chosen.send }] : [];
  return (
    <div className="flex h-full min-h-0 flex-col pt-2">
      <div className="flex flex-wrap items-center justify-between gap-x-4 px-4">
        <span className="text-xs text-soft">
          {chosen && (
            <Link to={openAt("/interfaces", "interfaces", chosen.name)} className="font-mono">
              {chosen.name}
            </Link>
          )}
          {chosen && zones.filter((z) => z.interfaces.includes(chosen.name)).map((z) => ` ${z.name}`)}
        </span>
        <Legend series={series.map((s) => ({ ...s, label: `${s.label} ${last(s.values) < 0 ? "" : rate(last(s.values))}` }))} />
      </div>
      <div className="min-h-0 flex-1">
        <TimeChart label={`Traffic of ${chosen?.name ?? "the interfaces"}`} series={series} from={Date.parse(m?.from ?? "") || 0} step={(m?.stepSeconds ?? 1) * 1000} format={rate} empty={why(past, measured)} />
      </div>
    </div>
  );
}

/** Joins neighbours, so a graph of bars has no more of them than there is room for. */
function joined(values: number[], by: number, perMinute: number) {
  const out: number[] = [];
  for (let end = values.length; end > 0; end -= by) {
    const part = values.slice(Math.max(0, end - by), end).filter((v) => v >= 0);
    out.unshift(part.length ? Math.round(part.reduce((a, v) => a + v, 0) * perMinute) : -1);
  }
  return out;
}

function Decisions({ card, range }: CardProps) {
  const go = useNavigate();
  const past = useMeasured(range);
  const m = past.data;
  const step = (m?.stepSeconds ?? 1) * 1000;
  const points = m?.log.allowed.length || m?.log.blocked.length || 0;
  const by = Math.max(1, Math.ceil(points / (card.width > 7 ? 80 : 45)));
  const log = m ? [{ label: "Blocked", color: colors.stopped, values: joined(m.log.blocked, by, step / 60_000) }, { label: "Allowed and logged", color: colors.receive, values: joined(m.log.allowed, by, step / 60_000) }] : [];
  const from = (Date.parse(m?.from ?? "") || 0) + points * step - (log[0]?.values.length ?? 0) * step * by;
  return (
    <div className="flex h-full min-h-0 flex-col pt-2">
      <div className="flex justify-end px-4">
        <Legend series={log} />
      </div>
      <div className="min-h-0 flex-1">
        <TimeChart bars label="Decisions in the log" series={log} from={from} step={step * by} format={whole} empty={why(past, "Nothing in the log at this time. Policies write to it when their log setting is on.")} onPick={(a, b) => void go(`/log?${new URLSearchParams({ from: new Date(a).toISOString(), to: new Date(b).toISOString() })}`)} />
      </div>
    </div>
  );
}

const countryNames = new Intl.DisplayNames(["en"], { type: "region" });
type Top = { title: string; view: string; /** The word for the search in the log. */ field?: string; by?: Schemas["ReportField"]; empty?: string };
const tops: Record<string, Top> = {
  devices: { title: "Top devices", view: "devices", field: "address" },
  apps: { title: "Top apps", view: "apps", field: "app" },
  destinations: { title: "Top destinations", view: "websites", field: "address" },
  site: { title: "Top websites", view: "websites", by: "site", field: "site" },
  category: { title: "App categories", view: "apps", by: "category" },
  country: { title: "Top countries", view: "", by: "country", field: "country" },
  user: { title: "Top users", view: "devices", by: "user", field: "user" },
  policy: { title: "Traffic by policy", view: "policies", by: "policy", field: "policy" },
  port: { title: "Top services", view: "", by: "port", field: "port" },
  from: { title: "Traffic by zone", view: "policies", by: "from" },
};
const topOf = (c: Card) => tops[c.options?.of ?? ""] ?? tops.devices!;
const reportPage = (view: string, range: Range) => `/reports?${new URLSearchParams({ ...(view && { view }), range })}`;

function TopList({ card, range }: CardProps) {
  const go = useNavigate();
  const t = topOf(card);
  const of = card.options?.of && tops[card.options.of] ? card.options.of : "devices";
  const usage = useUsage(range, !t.by);
  const report = useReport(range, t.by ?? "site", undefined, !!t.by);
  const asked = t.by ? report : usage;
  if (t.by && report.data && !report.data.enabled)
    return (
      <Empty>
        <span>
          Reports are turned off. <Link to="/reports">Turn them on</Link>
        </span>
      </Empty>
    );
  const open = (key: string) => () => {
    const port = /^\S+ (\d+)$/.exec(key)?.[1];
    void go(t.field && key ? logPage(port && of === "apps" ? word("port", port) : word(t.field, key), back(range)) : reportPage(t.view, range));
  };
  const total = (v: { receivedBytes: number; sentBytes: number }) => v.receivedBytes + v.sentBytes;
  const name = (key: string, label?: string) => (key === "" ? (t.by === "user" ? "Unidentified user" : t.by === "policy" ? "No matching policy" : "Unknown") : key === "*" ? "Other" : (label ?? (t.by === "country" && /^[A-Z]{2}$/.test(key) ? (countryNames.of(key) ?? key) : key)));
  const rows = t.by
    ? (report.data?.lists[0]?.rows ?? []).map((r) => ({ ...r, label: name(r.key, r.label) })).sort((a, b) => total(b) - total(a))
    : (usage.data?.[of as "devices" | "apps" | "destinations"] ?? []).map((u) => ({ ...u, label: u.name ?? u.key }));
  const empty = why(asked, measured);
  if (card.options?.look === "ring") return <Ring empty={empty} total={bytes(rows.reduce((a, r) => a + total(r), 0))} shares={rows.map((r): Share => ({ key: r.key, label: r.label, value: total(r), text: bytes(total(r)), to: open(r.key) }))} />;
  return (
    <div className="h-full overflow-hidden">
      <Ranking empty={empty} rows={rows.slice(0, fits(card, 36)).map((r) => ({ key: r.key, label: r.label, value: total(r), text: bytes(total(r)), title: `${r.label}: ${bytes(r.receivedBytes)} received, ${bytes(r.sentBytes)} sent`, hint: "Shows it in the log", to: open(r.key) }))} />
    </div>
  );
}

function Speeds({ card }: CardProps) {
  const go = useNavigate();
  const t = useQuery({ queryKey: ["traffic"], queryFn: () => take(client.GET("/status/traffic")), refetchInterval: 5000 });
  const sum = (d: Schemas["DeviceTraffic"]) => d.receiveBitsPerSecond + d.sendBitsPerSecond;
  return (
    <div className="h-full overflow-hidden">
      <Ranking empty={why(t, "No device uses the line now.")} rows={[...(t.data ?? [])].sort((a, b) => sum(b) - sum(a)).slice(0, fits(card, 36)).map((d) => ({ key: d.address, label: d.name ?? d.address, value: sum(d), text: `↓ ${rate(d.receiveBitsPerSecond)}  ↑ ${rate(d.sendBitsPerSecond)}`, title: `${d.address}, ${d.connections} connections`, hint: "Follows its traffic on the map", to: () => void go(mapPage({ mac: d.mac, addresses: [d.address] })) }))} />
    </div>
  );
}

function Stopped({ card }: CardProps) {
  const limit = card.height * 5;
  const e = useQuery({ queryKey: ["events", "stopped", limit], queryFn: () => take(client.GET("/events", { params: { query: { search: "action:blocked", limit } } })), refetchInterval: 5000 });
  return (
    <Lines
      empty={why(e, "Nothing was blocked.")}
      lines={(e.data ?? []).map((x) => ({
        key: String(x.id), to: `${logPage("action:blocked")}&event=${x.id}`,
        main: <span className="font-mono text-xs">{x.source ?? "—"} → {x.service ?? (x.destinationPort ? `${x.destination}:${x.destinationPort}` : (x.destination ?? "—"))}</span>,
        end: <span className="flex items-center gap-2">{new Date(x.time).toLocaleTimeString()} <Result e={x} /></span>,
      }))}
    />
  );
}

// ---- security ----

const scoreColor = (n: number) => (n >= 80 ? "var(--color-good)" : n >= 50 ? "var(--color-warn)" : "var(--color-bad)");
function Score({ card }: CardProps) {
  const r = useSecurityCheck(false);
  if (!r.data) return <Empty>{why(r, "")}</Empty>;
  const open = r.data.findings.filter((f) => !f.accepted);
  const order = { high: 0, medium: 1, low: 2 };
  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="min-h-0 flex-1 px-4 pt-3">
        <Meter value={r.data.score} label="Security posture" color={scoreColor(r.data.score)} />
      </div>
      <p className="px-4 py-1 text-center text-xs text-soft">{open.length ? `${open.length} ${open.length === 1 ? "thing" : "things"} to look at` : "Nothing to do"}</p>
      <ul className="pb-2">
        {[...open].sort((a, b) => order[a.importance] - order[b.importance]).slice(0, Math.max(0, card.height - 1)).map((f) => (
          <li key={f.id}>
            <Link to="/security-check" title={f.text} className="flex items-center gap-2 px-4 py-[3px] text-xs text-ink-2! no-underline! hover:bg-hover">
              <TriangleAlert size={12} aria-hidden className={f.importance === "high" ? "shrink-0 text-bad" : f.importance === "medium" ? "shrink-0 text-warn" : "shrink-0 text-soft"} />
              <span className="truncate">{f.title}</span>
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** What can protect the network, and whether it does. */
function Protection() {
  const c = useDraft().data?.config;
  const { can } = useHardware();
  if (!c) return <Empty>Loading…</Empty>;
  const modules = can("modules");
  const all: [string, string, boolean, offered?: boolean][] = [
    ["Intrusion prevention", "/ips", !!c.ips?.enabled, modules],
    ["Malware scanning", "/antivirus", !!c.antivirus?.enabled, modules],
    ["DNS filtering", "/dns-filtering", !!c.dnsFilter?.enabled, modules],
    ["Web filters", "/web-filters", c.policies.some((p) => p.webFilter && !p.disabled)],
    ["SSL inspection", "/decryption", !!c.decryption?.enabled],
    ["Threat blocking", "/threats", !!c.threatBlocking?.enabled],
    ["Quarantine", "/quarantine", !!c.quarantine?.enabled],
    ["Automatic blocklist", "/blocked", !!c.blockAttackers?.enabled],
    ["Behaviour analytics", "/behaviour", !!c.behaviour?.enabled],
    ["Honeypot", "/decoy", !!c.decoy?.enabled],
  ];
  return (
    <ul className="grid h-full auto-rows-min grid-cols-[repeat(auto-fill,minmax(150px,1fr))] content-start gap-x-2 overflow-y-auto px-2.5 py-2">
      {all.filter(([, , on, offered = true]) => on || offered).map(([label, to, on]) => (
        <li key={to}>
          <Link to={to} className="flex items-center gap-2 rounded-sm px-1.5 py-[3px] text-sm no-underline! hover:bg-hover">
            <span className={`grid size-4 shrink-0 place-items-center rounded-full ${on ? "bg-[color-mix(in_oklch,var(--color-good)_20%,transparent)] text-good" : "bg-hover text-soft"}`}>{on ? <CheckIcon size={11} strokeWidth={3} aria-hidden /> : <Minus size={11} aria-hidden />}</span>
            <span className={`min-w-0 flex-1 truncate ${on ? "text-ink-2" : "text-soft"}`}>{label}</span>
            <span className="text-xs text-soft">{on ? "on" : "off"}</span>
          </Link>
        </li>
      ))}
    </ul>
  );
}

function PolicyUse({ card }: CardProps) {
  const go = useNavigate();
  const p = useQuery({ queryKey: ["policies"], queryFn: () => take(client.GET("/status/policies")), refetchInterval: 5000 });
  const config = useDraft().data?.config;
  const all = (p.data ?? []).filter((x) => config?.policies.some((y) => y.name === x.name && !y.disabled));
  const never = all.filter((x) => !(x.total ?? x.matches)).length;
  const used = [...all].sort((a, b) => (b.total ?? b.matches) - (a.total ?? a.matches)).filter((x) => x.total ?? x.matches);
  return (
    <div className="flex h-full flex-col overflow-hidden">
      <div className="min-h-0 flex-1 overflow-hidden">
        <Ranking empty={why(p, "No policy matched anything yet.")} rows={used.slice(0, fits(card, 36) - (never ? 1 : 0)).map((x) => ({ key: x.name, label: x.name, value: x.total ?? x.matches, text: whole(x.total ?? x.matches), title: x.last && `Last used ${when(x.last)}`, hint: "Opens the policy", to: () => void go(openAt("/policies", "policies", x.name)) }))} />
      </div>
      {never > 0 && (
        <Link to="/security-check" className="px-4 pb-2 text-xs">
          {never} {never === 1 ? "policy was" : "policies were"} never used
        </Link>
      )}
    </div>
  );
}

function Attacks({ card, range }: CardProps) {
  const go = useNavigate();
  const r = useReport(range, "detail", "attack");
  const on = useDraft().data?.config.ips?.enabled;
  const rows = (r.data?.lists[0]?.rows ?? []).slice(0, fits(card, 36));
  return (
    <div className="h-full overflow-hidden">
      <Ranking empty={why(r, r.data && !r.data.enabled ? "Reporting is disabled." : on ? "No attacks found." : "Intrusion prevention is disabled.")} rows={rows.map((x) => ({ key: x.key, label: x.label ?? x.key, value: x.count, text: `${x.count.toLocaleString()}×`, title: `${x.label ?? x.key}, last ${when(x.last)}`, to: () => void go(reportPage("attacks", range)) }))} />
    </div>
  );
}

function IncidentList() {
  const s = useIncidents();
  const shown = (s.data?.incidents ?? []).filter((i) => i.decision !== "ignore" && (i.state === "open" || Date.now() - Date.parse(i.ended ?? i.last) < 86_400_000));
  return <Lines empty={why(s, s.data?.enabled ? "No incidents in the last 24 hours." : "Incident detection is disabled. Enable it from the title.")} lines={shown.map((i) => ({ key: i.id, main: i.title, about: i.cause, title: `${i.title}. ${i.cause}`, to: `/incidents?id=${i.id}`, end: <Tag tone={i.state === "open" ? severities[i.severity] : "good"}>{i.state === "open" ? i.severity : "resolved"}</Tag> }))} />;
}

function Behaviour() {
  const b = useQuery({ queryKey: ["behaviour"], queryFn: () => take(client.GET("/status/behaviour")), refetchInterval: 30_000 });
  return <Lines empty={why(b, b.data?.enabled ? "No device does anything unusual." : "Behaviour analytics is disabled. Enable it from the title.")} lines={(b.data?.findings ?? []).map((f) => ({ key: f.id, main: f.name ?? f.address, about: f.text, title: f.text, to: "/behaviour", end: when(f.last) }))} />;
}

function Isolated() {
  const q = useQuery({ queryKey: ["quarantine"], queryFn: () => take(client.GET("/status/quarantine")), refetchInterval: 10_000 });
  const b = useQuery({ queryKey: ["blocked"], queryFn: () => take(client.GET("/status/blocked")), refetchInterval: 10_000 });
  const lines: Line[] = [
    ...(q.data?.waiting ?? []).map((d) => ({ key: `waiting ${d.id}`, to: "/quarantine", main: d.hostname ?? d.addresses[0] ?? d.id, about: d.text, title: d.text, end: <Tag tone="warn">needs approval</Tag> })),
    ...(q.data?.devices ?? []).map((d) => ({ key: d.id, to: "/quarantine", main: d.hostname ?? d.addresses[0] ?? d.id, about: d.text, title: d.text, end: <Tag tone="bad">{d.action === "restrict" ? "restricted" : "quarantine"}</Tag> })),
    ...(b.data?.senders ?? []).map((s) => ({ key: s.address, to: "/blocked", main: <span className="font-mono text-xs">{s.address}</span>, about: s.text, title: s.text, end: <span>until {new Date(s.until).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}</span> })),
  ];
  return <Lines empty={why(q, "No device is in quarantine, and nobody is blocked.")} lines={lines} />;
}

function Threats() {
  const t = useQuery({ queryKey: ["threats"], queryFn: () => take(client.GET("/status/threats")), refetchInterval: 60_000 });
  const h = t.data?.hours ?? [];
  const series = [{ label: "From outside", color: colors.stopped, values: h.map((x) => x.packetsIn) }, { label: "From inside", color: colors.send, values: h.map((x) => x.packetsOut) }];
  return (
    <div className="flex h-full min-h-0 flex-col pt-2">
      <div className="flex justify-end px-4">
        <Legend series={series} />
      </div>
      <div className="min-h-0 flex-1">
        <TimeChart bars label="Packets stopped by threat blocking" series={series} from={Date.parse(h[0]?.time ?? "") || 0} step={3600_000} format={whole} empty={why(t, t.data?.active ? "Nothing from the lists was stopped." : "Threat blocking is disabled.")} />
      </div>
    </div>
  );
}

function ThreatFeed({ card }: CardProps) {
  const t = useQuery({ queryKey: ["threat-events", "card"], queryFn: () => take(client.GET("/status/threat-center/events", { params: { query: { limit: 20 } } })), refetchInterval: 5000 });
  return <Lines empty={why(t, "No threats were found.")} lines={(t.data ?? []).slice(0, fits(card, 42)).map((x) => ({ key: x.id, main: x.title, about: [origins[x.source].label, x.deviceName ?? x.device, x.remote].filter(Boolean).join(", "), title: x.title, to: `/threat-center?${new URLSearchParams(x.device ? { device: x.device } : x.remote ? { search: x.remote } : {})}`, end: <span className="flex items-center gap-2"><State t={x} /> {moment(x.time)}</span> }))} />;
}

// ---- network ----

/** The sockets of the machine, as one sees them on its front. */
function Ports({ card }: CardProps) {
  const machine = useMachine();
  const now = useInterfaces().data ?? [];
  const c = useDraft().data?.config;
  const sockets = machine.data?.ports ?? [];
  if (!sockets.length) return <Empty>{why(machine, "No ports were found.")}</Empty>;
  const big = card.height > 2;
  return (
    <ul className="flex h-full flex-wrap content-center items-start justify-center gap-x-1 gap-y-2 overflow-y-auto px-3 py-2">
      {sockets.map((p) => {
        const i = now.find((x) => x.name === p.name);
        const up = i?.up ?? p.up;
        const set = c?.interfaces.find((x) => x.name === p.name);
        const zones = c?.zones.filter((z) => z.interfaces.includes(p.name) || c.interfaces.some((x) => x.parent === p.name && z.interfaces.includes(x.name))).map((z) => z.name) ?? [];
        const speed = i?.speedMbps ?? p.megabits;
        const fast = speed ? (speed >= 1000 ? `${speed / 1000} Gbit/s` : `${speed} Mbit/s`) : "";
        return (
          <li key={p.name}>
            <Link
              to={set ? openAt("/interfaces", "interfaces", p.name) : "/interfaces"}
             
              title={[p.kind && portKinds[p.kind], p.card ?? p.model, i?.addresses.filter((a) => !a.startsWith("fe80")).join(", "), set?.description].filter(Boolean).join("\n")}
              className="flex w-[88px] flex-col items-center rounded-md px-1 py-1.5 text-center no-underline! hover:bg-hover"
            >
              <PortIcon quiet kind={p.kind} up={up} width={big ? 56 : 44} />
              <span className="mt-1 max-w-full truncate font-mono text-xs text-ink">{p.name}</span>
              <span className="max-w-full truncate text-[10px] text-soft">{zones.join(", ") || "no zone"}</span>
              <span className={`text-[10px] ${up ? "text-good" : "text-soft"}`}>{up ? fast || "up" : "no link"}</span>
            </Link>
          </li>
        );
      })}
    </ul>
  );
}

function InternetLines() {
  const l = useQuery({ queryKey: ["internet-lines"], queryFn: () => take(client.GET("/status/internet-lines")), refetchInterval: 30_000 });
  const tested = l.data?.tests[0];
  return (
    <Lines
      empty={why(l, "No WAN interface is measured.")}
      lines={[
        ...(l.data?.lines ?? []).map((x) => ({
          key: x.interface, to: "/internet-lines", main: <span className="font-mono">{x.interface}</span>,
          about: x.measured ? [x.milliseconds !== undefined && `${x.milliseconds.toFixed(0)} ms`, x.lossPercent !== undefined && `${x.lossPercent.toFixed(1)}% lost`, x.availablePercent !== undefined && `available ${x.availablePercent.toFixed(2)}%`].filter(Boolean).join(", ") : "not measured",
          end: <Tag tone={x.up ? "good" : "bad"}>{x.up ? "up" : "down"}</Tag>,
        })),
        ...(tested ? [{ key: "test", to: "/internet-lines", main: "Last speed test", about: `↓ ${tested.downloadMbit.toFixed(0)} ↑ ${tested.uploadMbit.toFixed(0)} Mbit/s`, end: when(tested.time) }] : []),
      ]}
    />
  );
}

function Peers() {
  const c = useDraft().data?.config;
  const v = useVpn();
  const peers = (v.data ?? []).flatMap((t) => t.peers.map((p) => ({ ...p, interface: t.interface })));
  return (
    <Lines
      empty={why(v, v.data?.length ? "No VPN peers yet." : "No VPN is set up.")}
      lines={peers.sort((a, b) => Number(b.connected) - Number(a.connected)).map((p) => ({ key: `${p.interface} ${p.name}`, to: pageOfTunnel(c, p.interface), main: p.user ?? p.name, about: `${p.interface}, ↓ ${bytes(p.rxBytes)} ↑ ${bytes(p.txBytes)}`, end: <Tag tone={p.connected ? "good" : "plain"}>{p.connected ? "connected" : "not connected"}</Tag> }))}
    />
  );
}

function RouteRing() {
  const go = useNavigate();
  const r = useRoutes({ table: "*", limit: 1, values: 20 });
  const from = r.data?.top?.find((t) => t.field === "protocol")?.values ?? [];
  return <Ring empty={why(r, "No routes.")} total={(r.data?.total ?? 0).toLocaleString()} unit="routes" shares={from.map((v) => ({ key: v.value, label: sourceOf(v.value), value: v.count, to: () => void go(routesPage("*", word("protocol", v.value))) }))} />;
}

const learnedFrom = learned.replace("protocol:", "");
function RouteNeighbors() {
  return <NeighborsCard empty={why} />;
}
function RouteList({ card }: CardProps) {
  return <RoutingTableCard table={card.options?.table} source={card.options?.source} empty={why} />;
}

function Subnets({ card }: CardProps) {
  const go = useNavigate();
  const p = useQuery({ queryKey: ["address-plan"], queryFn: () => take(client.GET("/status/address-plan")), refetchInterval: 30_000 });
  const all = (p.data?.subnets ?? []).filter((s) => s.total).sort((a, b) => b.usedPercent - a.usedPercent);
  return (
    <ul className="h-full overflow-y-auto py-1">
      {all.length ? (
        all.slice(0, fits(card, 38)).map((s) => (
          <li key={s.prefix + s.name}>
            <button type="button" className="block w-full px-4 py-1.5 text-left text-sm hover:bg-hover" onClick={() => void go("/address-plan")}>
              <span className="flex justify-between gap-3">
                <span className="truncate text-ink-2">{s.name || s.prefix}</span>
                <span className="text-xs text-ink tabular-nums">{s.used ?? 0} of {s.total!.toLocaleString()}</span>
              </span>
              <span aria-hidden className="mt-1 block h-1 rounded-full bg-hover">
                <span className="block h-full rounded-full" style={{ width: `${Math.max(1, s.usedPercent)}%`, background: s.usedPercent > 90 ? "var(--color-bad)" : colors.plain }} />
              </span>
            </button>
          </li>
        ))
      ) : (
        <Empty>{why(p, "No networks yet.")}</Empty>
      )}
    </ul>
  );
}

function Monitors() {
  const m = useQuery({ queryKey: ["monitors"], queryFn: () => take(client.GET("/status/monitors")), refetchInterval: 10_000 });
  return <Lines empty={why(m, "No monitors yet.")} lines={(m.data ?? []).map((x) => ({ key: x.name, main: x.name, about: x.error ?? (x.milliseconds !== undefined ? `${Math.round(x.milliseconds)} ms` : undefined), to: openAt("/monitors", "monitors", x.name), end: <Tag tone={!x.tested ? "plain" : x.up ? "good" : "bad"}>{!x.tested ? "not tested" : x.up ? "up" : "down"}</Tag> }))} />;
}

const balancerPage = "/load-balancers";
function Published() {
  const p = useBalancers();
  return (
    <Lines
      empty={why(p, unused)}
      lines={(p.data?.backends ?? []).map((x) => {
        const w = working(x.servers);
        return { key: x.name, main: x.name, about: `${x.connections} sessions, ${x.perSecond ?? 0} req/s${x.queued ? `, ${x.queued} queued` : ""}, TX ${bytes(x.bytesOut)}`, to: balancerPage, end: <Tag tone={w.tone}>{w.up} of {w.all} up</Tag> };
      })}
    />
  );
}

function Frontends() {
  const p = useBalancers();
  return (
    <Lines
      empty={why(p, unused)}
      lines={(p.data?.frontends ?? []).map((f) => ({
        key: frontendName(f), main: frontendName(f), title: f.services.join(", "), about: `${f.services.join(", ")}: ${f.connections} sessions, ${f.requestsPerSecond ?? f.perSecond} ${f.requestsPerSecond === undefined ? "sessions" : "req"}/s`, to: balancerPage,
        end: <Tag tone={f.up ? "good" : "bad"}>{f.up ? "Open" : "Down"}</Tag>,
      }))}
    />
  );
}

/** The backends one can choose: policies that a load balancer works for. */
const backendOptions = (c: Config): Option[] => [...c.policies.filter((x) => x.sendTo?.pool || x.sendTo?.reverseProxy).map((x) => ({ value: x.name })), ...(c.ruleSets ?? []).flatMap((s) => s.policies.filter((x) => x.sendTo?.pool || x.sendTo?.reverseProxy).map((x) => ({ value: `${s.name}/${x.name}` })))];
const backendChoice: Choices = { key: "backend", label: "Backend", of: backendOptions, none: "All backends" };
const worst = ["down", "draining", "disabled", "unchecked", "up"];

/** The worst come first, because the card may not show all. */
function ServerList({ card }: CardProps) {
  const p = useBalancers();
  const all = (p.data?.backends ?? []).filter((b) => !card.options?.backend || b.name === card.options.backend).flatMap((b) => b.servers.map((s) => ({ b, s })));
  return (
    <Lines
      empty={why(p, unused)}
      lines={all.sort((x, y) => worst.indexOf(x.s.state) - worst.indexOf(y.s.state)).map(({ b, s }) => ({
        key: `${b.name} ${s.name}`, main: `${s.name}, ${b.name}`, title: s.check, about: s.check ?? `${s.address}, ${s.connections} sessions, ${s.totalConnections.toLocaleString()} total`, to: balancerPage,
        end: <Tag tone={serverStates[s.state].tone}>{serverStates[s.state].label}</Tag>,
      }))}
    />
  );
}

function ServerRing({ card }: CardProps) {
  const p = useBalancers();
  const all = (p.data?.backends ?? []).filter((b) => !card.options?.backend || b.name === card.options.backend).flatMap((b) => b.servers);
  const shares = Object.entries(serverStates).map(([key, s]) => ({ key, label: s.label, color: s.color, value: all.filter((x) => x.state === key).length }));
  return <Ring shares={shares} total={String(all.length)} unit={all.length === 1 ? "server" : "servers"} empty={why(p, unused)} />;
}

const measureOf = (c: Card): Measure => (c.options?.of && c.options.of in measures ? (c.options.of as Measure) : "requests");
const Balancer = ({ card, range }: CardProps) => <BackendChart of={measureOf(card)} range={range} only={card.options?.backend} />;

/** Bytes per second for each interface, from two readings. */
function useRates() {
  const { data, dataUpdatedAt } = useInterfaces();
  const before = useRef<{ at: number; seen: Map<string, [number, number]> }>(undefined);
  const [rates, setRates] = useState(new Map<string, [number, number]>());
  useEffect(() => {
    if (!data) return;
    const seen = new Map(data.map((i): [string, [number, number]] => [i.name, [i.rxBytes, i.txBytes]]));
    const b = before.current;
    if (b && dataUpdatedAt > b.at) {
      const s = (dataUpdatedAt - b.at) / 1000;
      setRates(new Map([...seen].flatMap(([n, [rx, tx]]) => {
        const old = b.seen.get(n);
        return old ? [[n, [Math.max(0, rx - old[0]) / s, Math.max(0, tx - old[1]) / s]]] : [];
      })));
    }
    before.current = { at: dataUpdatedAt, seen };
  }, [data, dataUpdatedAt]);
  return { interfaces: data ?? [], rates };
}

type Connected = "up" | "down" | "all";
const none = "\n"; // no zone can have this name
function Interfaces() {
  const draft = useDraft();
  const { interfaces, rates } = useRates();
  const [link, setLink] = useState<Connected>("up");
  const [zone, setZone] = useState("");
  const [search, setSearch] = useState("");
  const zones = draft.data?.config.zones ?? [];
  const zoneOf = (name: string) => zones.find((z) => z.interfaces.includes(name))?.name;
  const words = search.trim().toLowerCase();
  const found = interfaces.filter((i) => (!zone || (zoneOf(i.name) ?? none) === zone) && [i.name, i.mac, i.card ?? "", ...i.addresses].some((x) => x.toLowerCase().includes(words)));
  const up = found.filter((i) => i.up);
  const down = found.filter((i) => !i.up);
  const shown = link === "all" ? found : link === "up" ? up : down;
  // A port in a zone should have a link, so say when it has none.
  const missing = down.filter((i) => zoneOf(i.name));
  return (
    <div className="h-full overflow-y-auto">
      <div className="flex flex-wrap items-center gap-3 border-b border-line px-4 py-2">
        <Choice
          label="Show interfaces"
          value={link}
          onChange={setLink}
          options={[
            { value: "up", label: "Connected", count: up.length },
            { value: "down", label: "Not connected", count: down.length },
            { value: "all", label: "All", count: found.length },
          ]}
        />
        <Select label="Zone" className="w-auto! max-md:w-full!" value={zone} onChange={setZone} options={[{ value: "", label: "All zones" }, ...zones.map((z) => ({ value: z.name })), { value: none, label: "Unassigned" }]} />
        <input aria-label="Search interfaces" type="search" className="field w-auto! min-w-48 flex-1" placeholder="Name, card or address" value={search} onChange={(e) => setSearch(e.target.value)} />
      </div>
      <Table filtered head={["Interface", "Zone", "Link", "Addresses", "RX", "TX", "Received", "Sent"]} empty={zone || words ? "Nothing matches." : link === "up" ? "No interface is connected." : link === "down" ? "All interfaces are connected." : "No interfaces."}>
        {shown.map((i) => (
          <tr key={i.name}>
            <Cell>
              <Link to={openAt("/interfaces", "interfaces", i.name)} className="font-mono font-medium">
                {i.name}
              </Link>
              {i.card && <p className="text-xs text-soft">{i.card}</p>}
            </Cell>
            <Cell>{zoneOf(i.name) && <Link to={openAt("/zones", "zones", zoneOf(i.name))}>{zoneOf(i.name)}</Link>}</Cell>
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
      {link === "up" && missing.length > 0 && <p className="border-t border-line px-5 py-3 text-sm text-soft">Not connected, but in a zone: {missing.map((i) => `${i.name} (${zoneOf(i.name)})`).join(", ")}</p>}
    </div>
  );
}

type Node = { key: string; icon: LucideIcon; label: string; about: string; /** Undefined when nobody knows. */ up?: boolean; to?: string; enter?: string };

/** This firewall in the middle, its internet lines on the left, and what it is connected to on the right. */
function Sites() {
  const go = useNavigate();
  const { ref, width, height } = useSize();
  const c = useDraft().data?.config;
  const name = useStatus().data?.hostname ?? "";
  const ports = useInterfaces().data ?? [];
  const sdwan = useSdwan().data;
  const vpn = useVpn().data ?? [];
  const cluster = useCluster().data;
  const server = useServer().data;
  const outside = [...new Set(c?.zones.filter((z) => /^(outside|wan|internet)$/i.test(z.name)).flatMap((z) => z.interfaces))];
  const left: Node[] = sdwan?.lines.length
    ? sdwan.lines.map((l) => ({ key: l.name, icon: Globe, label: l.name, about: [l.interface, l.measure.latencyMs !== undefined && `${l.measure.latencyMs.toFixed(0)} ms`].filter(Boolean).join(", "), up: l.measure.state === "up" ? true : l.measure.state === "down" ? false : undefined, to: "/sdwan" }))
    : outside.map((n) => ({ key: n, icon: Globe, label: n, about: ports.find((p) => p.name === n)?.addresses.find((a) => !a.startsWith("fe80"))?.replace(/\/.*/, "") ?? "internet", up: ports.find((p) => p.name === n)?.up, to: "/internet-lines" }));
  const right: Node[] = [];
  for (const m of cluster?.members ?? []) if (m.name !== cluster?.self) right.push({ key: `cluster ${m.name}`, icon: Shield, label: m.name, about: m.standby ? "cluster, standby" : "cluster", up: m.online, to: "/cluster" });
  const managed = scope.kind === "own" ? (server?.firewalls ?? []) : [];
  for (const f of managed) right.push({ key: `managed ${f.name}`, icon: Building2, label: f.name, about: f.connected ? (f.inSync ? "managed" : "managed, waits for changes") : "managed, offline", up: f.connected, enter: f.name });
  for (const s of c?.sdwan?.sites ?? []) {
    if (s.name === c?.sdwan?.name || managed.some((f) => f.name === s.name)) continue;
    const tunnels = sdwan?.tunnels.filter((t) => t.site === s.name) ?? [];
    const up = tunnels.filter((t) => t.measure.state === "up").length;
    right.push({ key: `site ${s.name}`, icon: Waypoints, label: s.name, about: `site, ${up} of ${tunnels.length} ways up`, up: tunnels.length ? up > 0 : undefined, to: openAt("/sdwan", "sdwan.sites", s.name) });
  }
  for (const t of vpn) {
    const kind = serviceOf(c?.interfaces.find((i) => i.name === t.interface), t.type);
    const on = t.peers.filter((p) => p.connected).length;
    right.push({ key: `vpn ${t.interface}`, icon: publishes(t) ? Cloud : t.peers.some((p) => p.user) ? Smartphone : Cable, label: t.interface, about: `${kind}, ${on} of ${t.peers.length} connected`, up: t.error ? false : t.peers.length ? on > 0 : undefined, to: pageOfTunnel(c, t.interface) });
  }
  const box = Math.min(190, width * 0.3);
  const tall = Math.max(height, Math.max(left.length, right.length) * 50);
  const y = (i: number, n: number) => ((i + 0.5) * tall) / Math.max(1, n);
  const line = (n: Node, i: number, all: number, side: -1 | 1) => {
    const [x1, x2] = side < 0 ? [12 + box, width / 2 - 34] : [width / 2 + 34, width - 12 - box];
    const [a, b] = side < 0 ? [y(i, all), tall / 2] : [tall / 2, y(i, all)];
    const mid = (x1 + x2) / 2;
    const color = n.up === undefined ? "var(--color-line-strong)" : n.up ? "var(--color-good)" : "var(--color-bad)";
    return <path key={n.key} d={`M${x1},${a}C${mid},${a} ${mid},${b} ${x2},${b}`} fill="none" stroke={color} strokeWidth={1.6} strokeDasharray={n.up === false ? "4 4" : undefined} />;
  };
  const node = (n: Node, i: number, all: number, side: -1 | 1) => (
    <button
      key={n.key}
      type="button"
      title={n.enter ? `Work on ${n.label}` : undefined}
      className="absolute flex items-center gap-2 rounded-md border border-line bg-raised px-2.5 py-1.5 text-left hover:border-line-strong"
      style={{ width: box, top: y(i, all), transform: "translateY(-50%)", ...(side < 0 ? { left: 12 } : { right: 12 }) }}
      onClick={() => (n.enter ? enter({ kind: "firewall", name: n.enter }) : n.to && void go(n.to))}
    >
      <n.icon size={16} aria-hidden className={`shrink-0 ${n.up === undefined ? "text-soft" : n.up ? "text-good" : "text-bad"}`} />
      <span className="min-w-0">
        <span className="block truncate text-sm text-ink">{n.label}</span>
        <span className="block truncate text-[10px] text-soft">
          {n.about}
          {n.up === false && !n.enter && ", down"}
        </span>
      </span>
    </button>
  );
  return (
    <div ref={ref} className="h-full overflow-y-auto">
      {width > 0 && (
        <div className="relative" style={{ height: tall }}>
          <svg width={width} height={tall} className="absolute inset-0" aria-hidden>
            {left.map((n, i) => line(n, i, left.length, -1))}
            {right.map((n, i) => line(n, i, right.length, 1))}
          </svg>
          {left.map((n, i) => node(n, i, left.length, -1))}
          <div className="absolute grid w-[104px] -translate-1/2 justify-items-center text-center" style={{ left: "50%", top: tall / 2 + 8 }}>
            <img src="/logo.webp" alt="" className="size-12 max-w-none" />
            <span className="mt-0.5 max-w-full truncate text-xs font-semibold text-ink">{name}</span>
          </div>
          {right.map((n, i) => node(n, i, right.length, 1))}
          {!right.length && (
            <p className="absolute top-1/2 right-3 -translate-y-1/2 text-xs text-soft" style={{ width: box }}>
              No other sites, VPNs or firewalls yet. <Link to="/vpn">Add a VPN</Link>
            </p>
          )}
        </div>
      )}
    </div>
  );
}

// ---- devices ----

const byOf: Record<string, { title: string; label: (d: Schemas["DeviceStatus"]) => string }> = {
  kind: { title: "Devices by kind", label: (d) => (d.kind ? deviceKinds[d.kind].label : "Unknown") },
  system: { title: "Devices by system", label: (d) => (d.system ? systems[d.system] : "Unknown") },
  zone: { title: "Devices by zone", label: (d) => d.zone ?? "No zone" },
  maker: { title: "Devices by maker", label: (d) => d.maker ?? "Unknown" },
};
function DeviceRing({ card }: CardProps) {
  const go = useNavigate();
  const d = useFound();
  const here = (d.data ?? []).filter((x) => x.connected !== false);
  const n = new Map<string, number>();
  const label = (byOf[card.options?.by ?? ""] ?? byOf.kind!).label;
  for (const x of here) n.set(label(x), (n.get(label(x)) ?? 0) + 1);
  // What nobody knows comes last, in grey.
  const shares = [...n].sort((a, b) => Number(a[0] === "Not known") - Number(b[0] === "Not known") || b[1] - a[1]).map(([k, value]): Share => ({ key: k, label: k, value, color: k === "Not known" ? "var(--color-line-strong)" : undefined, to: () => void go("/devices") }));
  return <Ring empty={why(d, "No devices are connected.")} total={String(here.length)} unit="connected" shares={shares} />;
}

function NewDevices({ card }: CardProps) {
  const d = useFound();
  const all = (d.data ?? []).filter((x) => x.firstSeen).sort((a, b) => Date.parse(b.firstSeen!) - Date.parse(a.firstSeen!));
  return <Lines empty={why(d, "No devices were found yet.")} lines={all.slice(0, card.height * 4).map((x) => ({ key: x.mac ?? x.addresses[0] ?? "", to: mapPage(x), main: <span className="flex items-center gap-2"><KindIcon kind={x.kind} size={22} /> {titleOf(x)}</span>, end: when(x.firstSeen!) }))} />;
}

// ---- names and AI ----

const filterOff = "DNS filtering is off.";
function Names({ range }: CardProps) {
  const on = Boolean(useFilter().data?.screens);
  const a = useDnsActivity(dnsRange(range), on);
  const d = a.data;
  const series = [
    { label: "Answered", color: colors.plain, values: d?.questions.map((n, i) => Math.max(0, n - (d.blocked[i] ?? 0))) ?? [] },
    { label: "Blocked", color: colors.stopped, values: d?.blocked ?? [] },
  ];
  return <TimeChart label="DNS queries" bars series={series} from={Date.parse(d?.from ?? "") || 0} step={(d?.stepSeconds ?? 60) * 1000} format={whole} empty={on ? why(a, "No queries in this period.") : filterOff} />;
}
function BlockedNames({ card, range }: CardProps) {
  const go = useNavigate();
  const on = Boolean(useFilter().data?.screens);
  const a = useDnsActivity(dnsRange(range), on);
  return <Ranking rows={(a.data?.blockedNames ?? []).slice(0, fits(card, 38)).map((c) => ({ key: c.key, label: c.key, value: c.count, text: c.count.toLocaleString(), to: () => void go(`/dns-activity?${new URLSearchParams({ name: c.key })}`) }))} empty={on ? why(a, "No blocked queries in this period.") : filterOff} />;
}
function AiCost({ card, range }: CardProps) {
  const on = Boolean(useGateway().data?.working);
  const u = useAiUsage(range, on);
  const d = u.data;
  if (!d) return <Empty>{on ? why(u, "") : "The AI gateway is off."}</Empty>;
  return (
    <div className="flex h-full min-h-0 flex-col">
      <p className="flex items-baseline gap-2 px-4 pt-2 text-lg font-semibold tabular-nums">
        {dollars(d.total.dollars)} <span className="truncate text-xs font-normal text-soft">{many(d.total.inputTokens + d.total.outputTokens)} tokens in {many(d.total.requests)} requests</span>
      </p>
      <div className="min-h-0 flex-1 overflow-hidden">
        <Ranking rows={[...d.people].sort((a, b) => b.dollars - a.dollars || b.requests - a.requests).slice(0, Math.max(1, fits(card, 38) - 1)).map((p) => ({ key: p.key, label: p.key || "Unknown", value: p.dollars, text: dollars(p.dollars) }))} empty="No use in this period." />
      </div>
    </div>
  );
}

// ---- all of them ----

const look: Choices = { key: "look", label: "Shown as", of: () => [{ value: "ring", label: "A ring" }], none: "Bars" };

export const kinds: Record<string, Kind> = {
  system: { title: "System information", about: "Name, software, addresses and machine", group: "Firewall", width: 3, height: 3, to: "/system", Body: System },
  processor: { title: "CPU", about: "How busy it is, as a number or a graph", group: "Firewall", width: 2, height: 1, small: true, ranged: true, to: "/hardware?part=processor", Body: Processor },
  memory: { title: "Memory", about: "How much is used", group: "Firewall", width: 2, height: 1, small: true, ranged: true, to: "/hardware?part=processor", Body: Memory },
  temperature: { title: "Temperature", about: "Of the processor", group: "Firewall", width: 2, height: 1, small: true, ranged: true, to: "/hardware?part=sensors", Body: Temperature },
  configuration: { title: "Configuration", about: "The version in force, and who made it", group: "Firewall", width: 2, height: 1, small: true, to: "/history", Body: Configuration },
  space: { title: "Disk usage", about: "For the system, the configuration and logs", group: "Firewall", width: 3, height: 2, to: "/hardware?part=drives", Body: Space },
  alerts: { title: "Alerts", about: "What happened that somebody may want to know", group: "Firewall", width: 4, height: 3, to: "/notifications", Body: Alerts },
  updates: { title: "Updates", about: "What has a newer version", group: "Firewall", width: 3, height: 2, to: "/updates", Body: News },
  modules: { title: "Modules", about: "Which run, and their memory", group: "Firewall", width: 4, height: 3, to: "/modules", Body: ModuleList },

  traffic: { title: "Traffic", about: "Speed of one interface over time", group: "Traffic", width: 6, height: 3, ranged: true, to: "/live", options: [{ key: "interface", label: "Interface", of: ports, none: "WAN throughput" }], Body: Traffic },
  connections: { title: "Connections", about: "How many are open", group: "Traffic", width: 2, height: 1, small: true, ranged: true, to: "/live", Body: Connections },
  top: {
    title: (c) => topOf(c).title, about: "By how much they send and receive", group: "Traffic", width: 3, height: 3, ranged: true, to: (c, r) => reportPage(topOf(c).view, r),
    options: [{ key: "of", label: "Metric", of: () => Object.entries(tops).map(([value, t]) => ({ value, label: t.title })) }, look], also: Object.keys(tops).map((of) => ({ of })), Body: TopList,
  },
  speeds: { title: "Top talkers", about: "Devices by their speed at this moment", group: "Traffic", width: 4, height: 3, to: "/live", Body: Speeds },

  score: { title: "Security posture", about: "The score, and what to look at first", group: "Security", width: 3, height: 3, to: "/security-check", Body: Score },
  protection: { title: "Protection", about: "What is turned on and what is not", group: "Security", width: 3, height: 3, to: "/security-check", Body: Protection },
  decisions: { title: "Decisions in the log", about: "Allowed and blocked over time", group: "Security", width: 6, height: 2, ranged: true, to: "/log", Body: Decisions },
  blocked: { title: "Blocked", about: "How many connections were refused", group: "Security", width: 2, height: 1, small: true, ranged: true, to: (_, r) => logPage("action:blocked", back(r)), Body: Blocked },
  stopped: { title: "Recent blocks", about: "The newest entries of the log", group: "Security", width: 4, height: 3, to: logPage("action:blocked"), Body: Stopped },
  policies: { title: "Policy hit count", about: "Which match most, and how many never do", group: "Security", width: 4, height: 3, to: "/policies", Body: PolicyUse },
  attacks: { title: "Attacks", about: "What intrusion prevention found", group: "Security", width: 4, height: 3, ranged: true, to: (_, r) => reportPage("attacks", r), Body: Attacks },
  threats: { title: "Threat blocking", about: "Stopped traffic with known bad addresses, by hour", group: "Security", width: 4, height: 3, to: "/threats", Body: Threats },
  "threat-feed": { title: "Live threats", about: "The newest threats of all protections", group: "Security", width: 6, height: 3, to: "/threat-center", Body: ThreatFeed },
  "threat-hours": { title: "Threats by hour", about: "What all protections blocked and detected in the last day", group: "Security", width: 6, height: 2, to: "/threat-center", Body: () => <ThreatHours empty="No threats were found." /> },
  isolated: { title: "Quarantine and blocklist", about: "Devices cut off, and senders that have to wait", group: "Security", width: 4, height: 3, to: "/quarantine", Body: Isolated },
  behaviour: { title: "Behaviour analytics", about: "Devices that do what they never did", group: "Security", width: 4, height: 3, to: "/behaviour", Body: Behaviour },

  names: { title: "DNS queries", about: "Questions to the DNS filter over time, and how many it blocked", group: "Security", width: 6, height: 2, ranged: true, to: "/dns-activity", Body: Names },
  "blocked-names": { title: "Blocked DNS queries", about: "Those that devices asked for most", group: "Security", width: 3, height: 3, ranged: true, to: "/dns-activity?result=blocked", Body: BlockedNames },
  ai: { title: "AI usage", about: "What it cost, and who used most", group: "Traffic", width: 3, height: 3, ranged: true, to: "/ai-usage", Body: AiCost },

  sites: { title: "Firewalls and sites", about: "A picture of the lines, VPNs, other sites and firewalls", group: "Network", width: 6, height: 4, to: "/sdwan", Body: Sites },
  ports: { title: "Ports", about: "The sockets of the machine and their links", group: "Network", width: 6, height: 2, to: "/interfaces", Body: Ports },
  interfaces: { title: "Interfaces", about: "All of them in a table, with speed and addresses", group: "Network", width: 12, height: 4, to: "/interfaces", Body: Interfaces },
  lines: { title: "WAN links", about: "Delay, losses and outages", group: "Network", width: 4, height: 2, to: "/internet-lines", Body: InternetLines },
  vpn: { title: "VPN", about: "Who is connected", group: "Network", width: 4, height: 3, to: "/vpn", Body: Peers },
  "routing-table": {
    title: (c) => (c.options?.table ? `Routing table ${c.options.table === "*" ? "of all VRFs" : c.options.table}` : "Routing table"), about: "Networks, gateways and where each route comes from, of one VRF or all", group: "Network", width: 6, height: 3,
    to: (c) => routesPage(c.options?.table, c.options?.source && `protocol:${c.options.source}`),
    options: [
      { key: "table", label: "VRF", of: tableOptions, none: "Global (default)" },
      { key: "source", label: "Routes from", of: () => [{ value: learnedFrom, label: "All routing protocols" }, ...Object.entries(sources).map(([value, label]) => ({ value, label }))], none: "Every source" },
    ],
    Body: RouteList,
  },
  "routing-neighbors": { title: "Routing neighbors", about: "BGP, OSPF, IS-IS, RIP and BFD sessions, and whether they are up", group: "Network", width: 4, height: 3, to: "/routing", Body: RouteNeighbors },
  routes: { title: "Routes", about: "Where they come from", group: "Network", width: 4, height: 3, to: "/routes", Body: RouteRing },
  subnets: { title: "Addresses in use", about: "How full each network is", group: "Network", width: 4, height: 3, to: "/address-plan", Body: Subnets },
  incidents: { title: "Incidents", about: "What goes wrong, with its probable cause", group: "Firewall", width: 6, height: 3, to: "/incidents", Body: IncidentList },
  monitors: { title: "Monitors", about: "What you watch, and whether it answers", group: "Network", width: 4, height: 3, to: "/monitors", Body: Monitors },

  balancer: {
    title: (c) => measures[measureOf(c)].title, about: "Time series per backend", group: "Load balancer", width: 6, height: 2, ranged: true, to: (_, r) => `/reports?view=load-balancer&range=${r}`,
    options: [{ key: "of", label: "Metric", of: () => Object.entries(measures).map(([value, m]) => ({ value, label: m.short })) }, backendChoice], also: Object.keys(measures).map((of) => ({ of })), Body: Balancer,
  },
  servers: { title: "Load balancer servers", about: "Count by status", group: "Load balancer", width: 3, height: 3, to: balancerPage, options: [backendChoice], Body: ServerRing },
  "server-list": { title: "Backend server status", about: "Health check result per server, failed ones first", group: "Load balancer", width: 4, height: 3, to: balancerPage, options: [backendChoice], Body: ServerList },
  frontends: { title: "Load balancer frontends", about: "Sessions and rate per bind address", group: "Load balancer", width: 4, height: 3, to: balancerPage, Body: Frontends },
  published: { title: "Load balancer backends", about: "Sessions, queue and servers up per backend", group: "Load balancer", width: 4, height: 3, to: balancerPage, Body: Published },

  devices: { title: (c) => (byOf[c.options?.by ?? ""] ?? byOf.kind!).title, about: "How many of each are connected", group: "Devices", width: 4, height: 3, to: "/devices", options: [{ key: "by", label: "Count by", of: () => Object.entries(byOf).map(([value, b]) => ({ value, label: b.title.replace("Devices by ", "") })) }], also: Object.keys(byOf).map((by) => ({ by })), Body: DeviceRing },
  "new-devices": { title: "New devices", about: "Those seen for the first time", group: "Devices", width: 4, height: 3, to: "/devices", Body: NewDevices },
};

export const titleOfCard = (c: Card) => {
  const t = kinds[c.kind]?.title;
  return c.title || (typeof t === "function" ? t(c) : t) || c.kind;
};
