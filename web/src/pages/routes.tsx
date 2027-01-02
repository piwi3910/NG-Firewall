import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { type ReactNode, useContext, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { type Config, client, take, useDraft } from "../api";
import { ColumnFilter, FilterBar, type FilterField, type Filters } from "../filters";
import { Making } from "../making";
import { Select } from "../picker";
import type { components } from "../schema";
import { live as onFirewall } from "../scope";
import { Button, Cell, Choice, duration, Notice, Panel, SortHead, Table, Tag } from "../ui";
import { mono } from "./live";
import { Help } from "../help";

type Route = components["schemas"]["RouteStatus"];

/** Where routes come from, in words. */
export const sources: Record<string, string> = {
  connected: "Connected", static: "Static", dhcp: "DHCP", ppp: "PPPoE", ra: "Router advertisement (RA)", bgp: "BGP", ospf: "OSPF", isis: "IS-IS", rip: "RIP", ripng: "RIPng", sdwan: "SD-WAN", kernel: "Kernel",
};
export const sourceOf = (protocol: string) => sources[protocol] ?? protocol;
/** The search for what other routers told. */
export const learned = "protocol:bgp,ospf,isis,rip,ripng";

const states: Record<string, { tone: "good" | "bad" | "plain"; label: string }> = { used: { tone: "good", label: "Active" }, candidate: { tone: "plain", label: "Candidate" }, down: { tone: "bad", label: "Down" } };
const stateOf = (r: Route) => states[r.used !== false ? "used" : r.hops.some((h) => h.active) ? "candidate" : "down"]!;

const main = "main";
/** Stands for all tables, and no table can have this name. */
const every = "*";
const known = (config?: Config) => [main, ...(config?.vrfs ?? []).map((v) => v.name)];
const tableName = (t: string, vrfs: string[]) => (t === every ? "All tables" : t === main ? "Main" : vrfs.includes(t) ? t : t === "sdwan" ? "SD-WAN" : `Policy routing ${t}`);
/** A way in the choice of tables on cards and pages. */
export const tableOptions = (config: Config) => [...known(config).slice(1).map((value) => ({ value })), { value: every, label: "All tables" }];

export const routesPage = (table = main, search = "") => `/routes?${new URLSearchParams({ ...(table !== main && { table }), ...(search && { search }) })}`;

/** Asks for a page of routes. A table with the whole internet in it is not asked for all the time. */
export function useRoutes(query: { table: string; search?: string; sort?: string; offset?: number; limit: number; values?: number }) {
  const { table, search, ...rest } = query;
  return useQuery({
    queryKey: ["routes", query],
    queryFn: () => take(client.GET("/status/routes", { params: { query: { table: table === every ? undefined : table, search: search || undefined, ...rest } } })),
    refetchInterval: (q) => ((q.state.data?.tables ?? []).reduce((a, t) => a + t.count, 0) > 50_000 ? 60_000 : 10_000),
    placeholderData: keepPreviousData,
    retry: false,
    enabled: onFirewall,
  });
}

export const hops = (r: Route, show: (h: Route["hops"][number]) => ReactNode) => r.hops.map((h, i) => <div key={i}>{show(h)}</div>);

const filterFields: FilterField[] = [
  { field: "protocol", label: "Source", show: sourceOf },
  { field: "interface", label: "Interface" },
  { field: "gateway", label: "Gateway" },
  { field: "state", label: "State", show: (v) => states[v]?.label ?? v },
  { field: "family", label: "IPv4 or IPv6", show: (v) => (v === "ipv6" ? "IPv6" : v === "ipv4" ? "IPv4" : v) },
  { field: "destination", label: "Network", hint: "Such as 10.0.0.0/8, with all inside of it" },
  { field: "metric", label: "Metric", hint: "Such as <100" },
  { field: "distance", label: "Administrative distance", hint: "Such as >20" },
  { field: "age", label: "Age (seconds)", hint: "Such as <3600" },
];

/** Which route an address takes, as the firewall answers it. */
function Lookup({ table }: { table: string }) {
  const [text, setText] = useState("");
  const [asked, setAsked] = useState("");
  const found = useQuery({
    queryKey: ["route-to", asked, table],
    queryFn: () => take(client.GET("/status/routes/lookup", { params: { query: { address: asked, table } } })),
    enabled: asked !== "",
    retry: false,
  });
  const r = found.data?.route;
  const others = found.data?.candidates ?? [];
  const way = (x: Route) => x.hops.map((h) => [h.gateway && `through ${h.gateway}`, h.interface && `on ${h.interface}`].filter(Boolean).join(" ")).join(" and ");
  return (
    <div className="border-b border-line px-4 py-3">
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (text.trim() === asked) void found.refetch();
          else setAsked(text.trim());
        }}
      >
        <label className="flex flex-wrap items-center gap-2 text-sm text-ink-2">
          Route to
          <input aria-label="Destination address" className="field w-64! py-1.5! font-mono" spellCheck={false} autoCapitalize="none" placeholder="192.0.2.7" value={text} onChange={(e) => setText(e.target.value)} />
        </label>
        <Button type="submit" disabled={!text.trim() || found.isFetching}>
          <Search size={16} /> Route lookup
        </Button>
      </form>
      {asked && (found.data || found.error) && (
        <div role="status" className="mt-3 text-sm">
          {found.error ? (
            <Notice tone="bad">{found.error.message}</Notice>
          ) : found.data?.result === "local" ? (
            <p><span className="font-mono">{asked}</span> is an address of the firewall itself.</p>
          ) : !r ? (
            <p><span className="font-mono">{asked}</span>: no route leads there.</p>
          ) : (
            <>
              <p>
                <span className="font-mono">{asked}</span> takes <strong className="font-mono">{r.destination}</strong> {way(r)} ({sourceOf(r.protocol)}).
              </p>
              {r.table !== table && <p>The table {table} has no route for it, so the table {r.table} decides.</p>}
              {others.map((o, i) => (
                <p key={i} className="text-soft">
                  {o.used ? "ECMP" : !o.hops.some((h) => h.active) ? "Down" : i === 0 ? "Backup route" : "After that"}: {way(o) || "no next hop"} ({sourceOf(o.protocol)}
                  {o.distance !== undefined && `, distance ${o.distance}`}
                  {o.metric !== undefined && `, metric ${o.metric}`})
                </p>
              ))}
              <p className="mt-1 text-xs text-soft">
                <Link to="/troubleshoot">Policy lookup</Link> <Help title="Policy lookup" about={{ doc: "routing#routing-table", text: "Policy routing and SD-WAN can override this route for traffic that the firewall forwards. The policy lookup on the page Diagnostics takes them into account." }} />
              </p>
            </>
          )}
        </div>
      )}
    </div>
  );
}

const size = 100;

/**
 * The routes in force and the candidates, from all sources, live. The firewall
 * searches, sorts and counts, because there can be a million.
 */
export function RoutingTable({ table: fixed, first = main, start = "" }: { /** The page chooses the table. */ table?: string; /** The table to begin with. */ first?: string; /** The search to begin with. */ start?: string }) {
  const [params, setParams] = useSearchParams();
  const asked = useContext(Making);
  const config = useDraft().data?.config;
  const [sort, setSort] = useState("destination");
  const [offset, setOffset] = useState(0);
  const table = fixed ?? params.get("table") ?? first;
  const search = params.get("search") ?? start;
  const set = (key: string, value: string) => {
    setOffset(0);
    setParams((p) => (p.set(key, value), p), { replace: true });
  };
  const live = useRoutes({ table, search, sort, offset, limit: size });
  if (!onFirewall || asked) return null;
  const vrfs = known(config);
  const counts = live.data?.tables ?? [];
  // A VRF without routes, or one that is not committed yet, is there too.
  const tables = [...new Set([...vrfs, ...counts.map((t) => t.value)])].map((value) => ({ value, label: tableName(value, vrfs), count: counts.find((t) => t.value === value)?.count ?? 0 }));
  const all = [...tables, { value: every, label: "All tables", count: counts.reduce((a, t) => a + t.count, 0) }];
  const filters: Filters = {
    fields: filterFields,
    search,
    onChange: (v) => set("search", v),
    about: ["routes", table],
    load: async (field, rest) => (await take(client.GET("/status/routes", { params: { query: { table: table === every ? undefined : table, search: rest || undefined, limit: 1, values: 200 } } }))).top?.find((t) => t.field === field)?.values ?? [],
  };
  const head = (label: string, field: string, filtered = true) => (
    <SortHead label={label} field={field} by={sort} onSort={(v) => (setOffset(0), setSort(v))}>
      {filtered && <ColumnFilter f={filters} field={field} />}
    </SortHead>
  );
  const routes = live.data?.routes ?? [];
  const total = live.data?.total ?? 0;
  const numbers = "whitespace-nowrap tabular-nums";
  return (
    <Panel title="Routing table" className="mt-4 [--rest:330px]">
      {fixed === undefined && tables.length > 1 && (
        <div className="border-b border-line px-4 py-2.5">
          {all.length <= 6 ? <Choice label="Routing table" value={table} options={all} onChange={(v) => set("table", v)} /> : <Select label="Routing table" className="max-w-sm" value={table} options={all.map((t) => ({ value: t.value, label: `${t.label} (${t.count.toLocaleString()})` }))} onChange={(v) => set("table", v)} />}
        </div>
      )}
      <Lookup table={vrfs.includes(table) ? table : main} />
      <div className="px-4 pt-3">
        <FilterBar f={filters} first={5} placeholder="A network or any words, or protocol:bgp not interface:wg0" />
      </div>
      {live.error && (
        <div className="p-4">
          <Notice tone="bad">{live.error.message}</Notice>
        </div>
      )}
      <Table
        filtered
        head={[head("Network", "destination"), head("Gateway", "gateway"), head("Interface", "interface"), head("Source", "protocol"), head("Administrative distance", "distance", false), head("Metric", "metric", false), head("Age", "age", false), head("State", "state"), ...(table === every ? [head("Table", "table", false)] : [])]}
        empty={live.isPending ? "Loading…" : search === learned ? "Other routers told no routes yet. Clear the filter to see all routes." : search ? "No routes match." : "No routes."}
      >
        {routes.map((r, i) => {
          const state = stateOf(r);
          return (
            <tr key={`${r.table} ${r.destination} ${i}`} className={r.used === false ? "opacity-70" : ""}>
              <Cell className="font-mono whitespace-nowrap">{r.destination}</Cell>
              <Cell className="whitespace-nowrap">{hops(r, (h) => mono(h.gateway))}</Cell>
              <Cell className="whitespace-nowrap">
                {hops(r, (h) => (
                  <>
                    {mono(h.interface)} {!h.active && r.hops.length > 1 && <Tag tone="bad">down</Tag>}
                  </>
                ))}
              </Cell>
              <Cell>{sourceOf(r.protocol)}</Cell>
              <Cell className={numbers}>{r.distance ?? "—"}</Cell>
              <Cell className={numbers}>{r.metric ?? "—"}</Cell>
              <Cell className={numbers}>{r.ageSeconds === undefined ? "—" : r.ageSeconds < 60 ? `${r.ageSeconds} s` : duration(r.ageSeconds)}</Cell>
              <Cell>
                <Tag tone={state.tone}>{state.label}</Tag>
              </Cell>
              {table === every && <Cell>{tableName(r.table, vrfs)}</Cell>}
            </tr>
          );
        })}
      </Table>
      {live.data && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-2 text-xs text-soft">
          <span role="status" className="tabular-nums">
            {total > routes.length || offset > 0 ? `${(offset + 1).toLocaleString()} to ${(offset + routes.length).toLocaleString()} of ${total.toLocaleString()} routes` : `${total.toLocaleString()} ${total === 1 ? "route" : "routes"}`}
            {live.data.complete === false && ". With this many, candidates of routing protocols are not listed. Find the route of an address to see them"}
          </span>
          {(total > routes.length || offset > 0) && (
            <span className="flex gap-2">
              <Button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - size))}>Previous</Button>
              <Button disabled={offset + size >= total || offset + size > 100_000} onClick={() => setOffset(offset + size)}>Next</Button>
            </span>
          )}
        </div>
      )}
    </Panel>
  );
}

/** The card of the dashboards: the same, without the tools around it. */
export function RoutingTableCard({ table = main, source, empty }: { table?: string; source?: string; empty: (q: { error: Error | null; isPending: boolean }, none: string) => string }) {
  const live = useRoutes({ table, search: source && `protocol:${source}`, limit: size });
  const vrfs = known(useDraft().data?.config);
  const rest = (live.data?.total ?? 0) - (live.data?.routes.length ?? 0);
  return (
    <div className="h-full overflow-y-auto">
      <Table filtered sorts head={["Network", "Gateway", "Interface", "Source", "State", ...(table === every ? ["Table"] : [])]} empty={empty(live, source ? "No routes from this source." : "No routes.")}>
        {(live.data?.routes ?? []).map((r, i) => {
          const state = stateOf(r);
          return (
            <tr key={`${r.table} ${r.destination} ${i}`}>
              <Cell className="font-mono whitespace-nowrap">{r.destination}</Cell>
              <Cell className="whitespace-nowrap">{hops(r, (h) => mono(h.gateway))}</Cell>
              <Cell className="whitespace-nowrap">{hops(r, (h) => mono(h.interface))}</Cell>
              <Cell>{sourceOf(r.protocol)}</Cell>
              <Cell>
                <Tag tone={state.tone}>{state.label}</Tag>
              </Cell>
              {table === every && <Cell>{tableName(r.table, vrfs)}</Cell>}
            </tr>
          );
        })}
      </Table>
      {rest > 0 && (
        <Link to={routesPage(table, source && `protocol:${source}`)} className="block px-4 py-2 text-xs">
          {rest.toLocaleString()} more
        </Link>
      )}
    </div>
  );
}
