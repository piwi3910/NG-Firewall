import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Download, LayoutDashboard } from "lucide-react";
import { type ReactNode, useState } from "react";
import { Link, useNavigate } from "react-router";
import { client, take, useAction, useRights } from "../api";
import { Part, type Range, ranges, storedRange, storeRange, Tile } from "../card";
import { Legend, type Series, TimeChart } from "../charts";
import { balancerCards, dashboardPage, fresh, useDesk } from "../desk";
import { Select } from "../picker";
import { openAt } from "../policy";
import type { components } from "../schema";
import { Button, bytes, Cell, Choice, duration, Notice, PageHead, Panel, Table, Tag } from "../ui";

type Schemas = components["schemas"];
type Backend = Schemas["PublishedStatus"];
type Server = Schemas["PublishedServerStatus"];
type Frontend = Schemas["FrontendStatus"];
type Past = Schemas["PublishedMeasurements"];

export const useBalancers = () => useQuery({ queryKey: ["load-balancers"], queryFn: () => take(client.GET("/status/load-balancers")), refetchInterval: 5000, retry: false });
export const usePast = (range: Range) =>
  useQuery({ queryKey: ["measurements", range], queryFn: () => take(client.GET("/status/history", { params: { query: { range } } })), refetchInterval: range === "hour" ? 10_000 : 60_000, placeholderData: keepPreviousData });

export const unused = "No policy refers to a load balancer.";
export const serverStates: Record<Server["state"], { label: string; tone: "good" | "bad" | "warn" | "plain"; color: string }> = {
  up: { label: "Up", tone: "good", color: "var(--color-good)" },
  unchecked: { label: "No check", tone: "plain", color: "var(--color-soft)" },
  draining: { label: "Drain", tone: "warn", color: "var(--color-warn)" },
  disabled: { label: "Maintenance", tone: "plain", color: "var(--color-line-strong)" },
  down: { label: "Down", tone: "bad", color: "var(--color-bad)" },
};
/** How many servers can get traffic, of those that should. */
export function working(of: Server[]) {
  const up = of.filter((s) => s.state === "up" || s.state === "unchecked").length;
  const all = up + of.filter((s) => s.state === "down").length;
  return { up, all, tone: up === 0 ? "bad" : up < all ? "warn" : "good" } as const;
}
const n = (v: number | undefined) => (v === undefined ? "—" : v.toLocaleString());
const whole = (v: number) => (v >= 10 || v === 0 ? Math.round(v).toLocaleString() : v.toFixed(v < 1 ? 2 : 1));
const ms = (v: number) => (v >= 1000 ? `${(v / 1000).toFixed(1)} s` : `${Math.round(v)} ms`);
const answerTime = (x: { mode?: string; times?: Schemas["ProxyTimes"]; answers?: unknown }) => (x.times ? ms(x.answers ? x.times.response : x.times.connect) : "—");
const addressOf = (f: Frontend) => `${f.address ? (f.address.includes(":") ? `[${f.address}]` : f.address) : "*"}:${f.port}`;
export const frontendName = (f: Frontend) => `${f.zone} ${addressOf(f)}`;

export const measures = {
  requests: { title: "Load balancer request rate", short: "Request rate (req/s)", about: "Requests or connections per second", format: whole },
  errors: { title: "Load balancer error rate", short: "Error rate (errors/s)", about: "Failed connections and 5xx answers per second", format: whole },
  response: { title: "Load balancer response time", short: "Response time", about: "Until a server answers", format: ms },
  up: { title: "Load balancer availability", short: "Availability", about: "Percentage of servers that are up", format: (v: number) => `${Math.round(v)}%` },
} satisfies Record<string, { title: string; short: string; about: string; format: (v: number) => string }>;
export type Measure = keyof typeof measures;

const colors = [1, 2, 3, 4, 5].map((i) => `var(--color-part-${i})`);
const total = (v: number[]) => v.reduce((a, x) => a + Math.max(0, x), 0);

/** One line for each backend. With many, the five with the most requests. */
export function BackendChart({ of, range, only }: { of: Measure; range: Range; only?: string }) {
  const past = usePast(range);
  const all = (past.data?.published ?? []).filter((p) => !only || p.name === only);
  const shown = all.length > colors.length ? [...all].sort((a, b) => total(b.requests) - total(a.requests)).slice(0, colors.length) : all;
  const series: Series[] = shown.map((p, i) => ({ label: p.name, color: colors[i]!, values: p[of] }));
  return (
    <div className="flex h-full min-h-0 flex-col pt-2">
      <div className="flex justify-end px-4">
        <Legend series={series} />
      </div>
      <div className="min-h-0 flex-1">
        <TimeChart label={measures[of].title} series={series} from={Date.parse(past.data?.from ?? "") || 0} step={(past.data?.stepSeconds ?? 1) * 1000} format={measures[of].format} empty={past.error?.message ?? (past.isPending ? "Loading…" : "No data yet.")} />
      </div>
    </div>
  );
}

const Answers = ({ of }: { of?: Schemas["HttpAnswers"] }) =>
  of ? (
    <span className="whitespace-nowrap tabular-nums" title={`2xx ${n(of.ok)}, 3xx ${n(of.redirect)}, 4xx ${n(of.clientError)}, 5xx ${n(of.serverError)}`}>
      {n(of.clientError)} / <span className={of.serverError ? "text-bad" : ""}>{n(of.serverError)}</span>
    </span>
  ) : (
    <span className="text-soft">—</span>
  );
const Num = ({ children, bad }: { children: ReactNode; bad?: boolean }) => <Cell className={`whitespace-nowrap tabular-nums ${bad ? "text-bad" : ""}`}>{children}</Cell>;

function Frontends({ of }: { of: Frontend[] }) {
  return (
    <Panel title="Frontends">
      <Table head={["Bind", "Policies", "Status", "Sessions", "Peak", "Sessions/s", "Total", "RX", "TX", "Denied", "Errors", "4xx / 5xx"]} empty={unused}>
        {of.map((f) => (
          <tr key={frontendName(f)}>
            <Cell>
              <span className="font-mono text-sm whitespace-nowrap">{addressOf(f)}</span>
              <p className="text-xs text-soft">{f.zone}, {f.mode}</p>
            </Cell>
            <Cell>{f.services.join(", ")}</Cell>
            <Cell><Tag tone={f.up ? "good" : "bad"}>{f.up ? "Open" : "Down"}</Tag></Cell>
            <Num>{n(f.connections)}{f.maxConnections ? <span className="text-soft"> of {n(f.maxConnections)}</span> : ""}</Num>
            <Num>{n(f.mostConnections)}</Num>
            <Num>{n(f.perSecond)}</Num>
            <Num>{n(f.totalRequests ?? f.totalConnections)}</Num>
            <Num>{bytes(f.bytesIn)}</Num>
            <Num>{bytes(f.bytesOut)}</Num>
            <Num>{n(f.denied)}</Num>
            <Num bad={f.errors > 0}>{n(f.errors)}</Num>
            <Cell><Answers of={f.answers} /></Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

const turns = [{ value: "on", label: "Ready" }, { value: "drain", label: "Drain" }, { value: "off", label: "Maint" }] as const;

function Backends({ of }: { of: Backend[] }) {
  const { operate } = useRights();
  const turn = useAction((x: { name: string; entry: string; state: Schemas["ServerTurn"]["state"] }) => take(client.PUT("/load-balancers/{name}/servers/{entry}", { params: { path: { name: x.name, entry: x.entry } }, body: { state: x.state } })));
  return (
    <>
      {turn.error && <Notice tone="bad">{turn.error.message}</Notice>}
      {of.map((b) => {
        const w = working(b.servers);
        return (
          <section key={b.name} className="az-card min-w-0">
            <header className="flex flex-wrap items-center gap-x-5 gap-y-1 border-b border-line px-4 py-2.5 text-sm">
              <h2 className="font-semibold">
                <Link to={openAt("/policies", "policies", b.name)}>{b.name}</Link>
                {b.pool && <> <span className="font-normal text-soft">to</span> <Link to={openAt("/server-pools", "serverPools", b.pool)}>{b.pool}</Link></>}
              </h2>
              <Tag tone={w.tone}>{w.up} of {w.all} up</Tag>
              <span className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-soft tabular-nums">
                <span>{n(b.connections)} sessions</span>
                <span>{n(b.perSecond)} req/s</span>
                <span className={b.queued ? "text-warn" : ""}>{n(b.queued)} queued</span>
                <span>{n(b.totalConnections)} total</span>
                <span className={b.errors ? "text-bad" : ""}>{n(b.errors)} errors</span>
                <span>{n(b.retries)} retries</span>
                <span>{answerTime(b)} response time</span>
                <span>RX {bytes(b.bytesIn)}, TX {bytes(b.bytesOut)}</span>
              </span>
            </header>
            <Table head={["Server", ...(operate && b.pool ? ["Admin state"] : []), "Status", "Sessions", "Queue", "Total", "Errors", "4xx / 5xx", "Response"]} empty="DNS has no address for the servers.">
              {b.servers.map((s) => {
                const state = serverStates[s.state];
                return (
                  <tr key={s.name}>
                    <Cell>
                      <span className="font-medium">{s.name}</span> {s.backup && <Tag>Backup</Tag>}
                      <p className="text-xs text-soft"><span className="font-mono">{s.address}</span>, weight {n(s.weight)}</p>
                    </Cell>
                    {operate && b.pool && (
                      <Cell className="w-0 whitespace-nowrap">
                        {s.entry && (
                          <Choice label={`Administrative state of ${s.entry}`} disabled={turn.isPending} value={s.state === "disabled" ? "off" : s.state === "draining" ? "drain" : "on"} options={[...turns]} onChange={(state) => turn.mutate({ name: b.pool!, entry: s.entry!, state })} />
                        )}
                      </Cell>
                    )}
                    <Cell>
                      <span className="flex items-center gap-2 whitespace-nowrap">
                        <Tag tone={state.tone}>{state.label}</Tag>
                        {s.changedSeconds !== undefined && <span className="text-xs text-soft">{duration(s.changedSeconds)}</span>}
                      </span>
                      {s.check && <p className="mt-0.5 min-w-40 text-xs text-bad">{s.check}</p>}
                      {!!s.failures && <p className="mt-0.5 text-xs text-soft">{n(s.failures)} {s.failures === 1 ? "transition" : "transitions"} to down</p>}
                    </Cell>
                    <Num>{n(s.connections)}{s.maxConnections ? <span className="text-soft"> of {n(s.maxConnections)}</span> : ""}</Num>
                    <Num>{n(s.queued)}</Num>
                    <Num>{n(s.totalConnections)}</Num>
                    <Num bad={!!s.errors}>{n(s.errors)}</Num>
                    <Cell><Answers of={s.answers} /></Cell>
                    <Num>{answerTime(s)}</Num>
                  </tr>
                );
              })}
            </Table>
          </section>
        );
      })}
    </>
  );
}

/** The live state of everything that shares traffic among servers. */
export function LoadBalancerStatus() {
  const q = useBalancers();
  const [range, setRange] = useState(storedRange);
  const desk = useDesk();
  const go = useNavigate();
  const d = q.data;
  const head = (
    <PageHead title="Load balancer status" about={{ text: `Live statistics of HAProxy, refreshed every 5 seconds. Counters start at zero whenever a commit reloads the load balancer${d?.uptimeSeconds === undefined ? "" : `, last ${duration(d.uptimeSeconds)} ago`}.\n\n- Frontend: an address and port that clients connect to, by source zone.\n- Backend: the pool of servers that a policy uses.\n- Queued: requests that wait because every server is at its maximum connections.\n- Errors: failed connections and aborted responses.\n- Response time: average of the last 1024 requests.\n\nReady, Drain and Maint change the administrative state of a server at once, as a version of its own in the history.`, doc: "load-balancer#status-of-frontends-backends-and-servers" }}>
      {d?.running && desk.loaded && (
        <Button
          onClick={() => {
            const id = fresh();
            desk.change((x) => void x.dashboards.push({ id, name: "Load balancer", cards: balancerCards() }));
            void go(dashboardPage(desk.dashboards, id));
          }}
        >
          <LayoutDashboard size={16} aria-hidden /> Add as a dashboard
        </Button>
      )}
      <Select label="Time" className="w-auto!" value={range} onChange={(v) => (setRange(v as Range), storeRange(v as Range))} options={ranges} />
    </PageHead>
  );
  if (!d) return <>{head}{q.error ? <Notice tone="bad">{q.error.message}</Notice> : <p className="text-soft">Loading…</p>}</>;
  if (!d.running) return <>{head}<Notice tone="info">{unused} <Link to="/server-pools">Add a load balancer</Link> and refer to it in a policy.</Notice></>;
  const servers = working(d.backends.flatMap((b) => b.servers));
  const ups = d.backends.filter((b) => working(b.servers).up > 0).length;
  const sum = (f: (b: Backend) => number | undefined) => d.backends.reduce((a, b) => a + (f(b) ?? 0), 0);
  return (
    <>
      {head}
      <div className="space-y-3">
        {q.error && <Notice tone="bad">{q.error.message}</Notice>}
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
          <Tile label="Frontends open" value={`${d.frontends.filter((f) => f.up).length} of ${d.frontends.length}`} />
          <Tile label="Backends up" value={`${ups} of ${d.backends.length}`} />
          <Tile label="Servers up" value={`${servers.up} of ${servers.all}`} />
          <Tile label="Sessions" value={n(d.frontends.reduce((a, f) => a + f.connections, 0))} />
          <Tile label="Request rate (req/s)" value={n(sum((b) => b.perSecond))} />
          <Tile label="Queued" value={n(sum((b) => b.queued))} />
        </div>
        <div className="grid gap-3 lg:grid-cols-3">
          {(["requests", "errors", "response"] as const).map((m) => (
            <Part key={m} title={measures[m].short} className="h-52">
              <BackendChart of={m} range={range} />
            </Part>
          ))}
        </div>
        <Frontends of={d.frontends} />
        <Backends of={d.backends} />
      </div>
    </>
  );
}

const mean = (v: number[], by?: number[]) => {
  let [sum, all] = [0, 0];
  v.forEach((x, i) => {
    const w = by ? Math.max(0, by[i] ?? 0) : 1;
    if (x >= 0) [sum, all] = [sum + x * w, all + w];
  });
  return all ? sum / all : undefined;
};
/** What a backend did in the whole time. */
function summary(p: Past, step: number) {
  const requests = total(p.requests) * step;
  return { name: p.name, requests, perSecond: mean(p.requests), most: Math.max(0, ...p.requests), errors: total(p.errors) * step, response: mean(p.response, p.requests) ?? mean(p.response), up: mean(p.up) };
}

/** The part of the page Reports about the load balancer. */
export function LoadBalancerReport({ range }: { range: Range }) {
  const past = usePast(range);
  const rows = (past.data?.published ?? []).map((p) => summary(p, past.data!.stepSeconds));
  const fixed = (v: number | undefined, digits: number) => (v === undefined ? "" : v.toFixed(digits));
  const save = () => {
    const cell = (v: string | number) => `"${String(v).replaceAll('"', '""')}"`;
    const lines = [["Backend", "Requests", "Average req/s", "Peak req/s", "Errors", "Response time (ms)", "Availability (%)"], ...rows.map((r) => [r.name, Math.round(r.requests), fixed(r.perSecond, 2), fixed(r.most, 2), Math.round(r.errors), fixed(r.response, 0), fixed(r.up, 2)])];
    const url = URL.createObjectURL(new Blob([lines.map((l) => l.map(cell).join(",")).join("\r\n")], { type: "text/csv" }));
    Object.assign(document.createElement("a"), { href: url, download: `load-balancer-${range}.csv` }).click();
    URL.revokeObjectURL(url);
  };
  return (
    <div className="space-y-3">
      {past.error && <Notice tone="bad">{past.error.message}</Notice>}
      <div className="grid gap-3 lg:grid-cols-2">
        {(Object.keys(measures) as Measure[]).map((m) => (
          <Part key={m} title={measures[m].short} className="h-56">
            <BackendChart of={m} range={range} />
          </Part>
        ))}
      </div>
      <Part title={range === "month" ? "Backends, last month" : "Backends"} more={rows.length > 0 && <Button onClick={save}><Download size={16} aria-hidden /> CSV</Button>}>
        <Table head={["Backend", "Requests", "Average req/s", "Peak req/s", "Errors", "Response time", "Availability"]} empty={past.isPending ? "Loading…" : unused}>
          {rows.map((r) => (
            <tr key={r.name}>
              <Cell><span className="font-medium">{r.name}</span></Cell>
              <Num>{n(Math.round(r.requests))}</Num>
              <Num>{r.perSecond === undefined ? "—" : whole(r.perSecond)}</Num>
              <Num>{whole(r.most)}</Num>
              <Num bad={r.errors >= 1}>{n(Math.round(r.errors))}</Num>
              <Num>{r.response === undefined ? "—" : ms(r.response)}</Num>
              <Num bad={r.up !== undefined && r.up < 99}>{r.up === undefined ? "—" : `${r.up.toFixed(r.up === 100 ? 0 : 1)}%`}</Num>
            </tr>
          ))}
        </Table>
      </Part>
    </div>
  );
}
