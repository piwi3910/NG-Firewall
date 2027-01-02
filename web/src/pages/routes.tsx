import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Search, X } from "lucide-react";
import { type ReactNode, useContext, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { type Config, client, take, useDraft } from "../api";
import { ColumnFilter, FilterBar, type FilterField, type Filters } from "../filters";
import { Making } from "../making";
import { Select } from "../picker";
import type { components } from "../schema";
import { live as onFirewall } from "../scope";
import { Button, Cell, Choice, duration, IconButton, Notice, Panel, SortHead, Table, Tag } from "../ui";
import { mono } from "./live";
import { Help } from "../help";

type Route = components["schemas"]["RouteStatus"];

/** Where routes come from, in words. */
export const sources: Record<string, string> = {
  local: "Local", connected: "Connected", static: "Static", dhcp: "DHCP", ppp: "PPPoE", ra: "Router advertisement (RA)", bgp: "BGP", ospf: "OSPF", isis: "IS-IS", rip: "RIP", ripng: "RIPng", sdwan: "SD-WAN", kernel: "Kernel",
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
const tableName = (t: string, vrfs: string[]) => (t === every ? "All tables" : t === main ? "Main" : vrfs.includes(t) ? t : t === "sdwan" ? "SD-WAN" : t === "52" ? "Tailscale" : /^\d+$/.test(t) ? `Table ${t}` : `Policy routing ${t}`);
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

/** Asks for the address to find the route of, next to the title of the table. */
function LookupForm({ onAsk }: { onAsk: (to: string) => void }) {
  const [text, setText] = useState("");
  return (
    <form
      className="flex items-center gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        onAsk(text.trim());
      }}
    >
      <input aria-label="Destination address" className="field w-40! font-mono sm:w-56!" spellCheck={false} autoCapitalize="none" placeholder="Route to 192.0.2.7" value={text} onChange={(e) => setText(e.target.value)} />
      <Button type="submit" disabled={!text.trim()}>
        <Search size={16} /> Route lookup
      </Button>
    </form>
  );
}

/** Which route an address takes, as the firewall answers it. */
function Lookup({ asked, again, table, onClose }: { asked: string; /** Counts how often the same address was asked for. */ again: number; table: string; onClose: () => void }) {
  const found = useQuery({
    queryKey: ["route-to", asked, table, again],
    queryFn: () => take(client.GET("/status/routes/lookup", { params: { query: { address: asked, table } } })),
    placeholderData: keepPreviousData,
    retry: false,
  });
  const r = found.data?.route;
  const others = found.data?.candidates ?? [];
  const way = (x: Route) => x.hops.map((h) => (h.interface && refusals.includes(h.interface) ? `(${h.interface})` : [h.gateway && `through ${h.gateway}`, h.interface && `on ${h.interface}`].filter(Boolean).join(" "))).join(" and ");
  if (!found.data && !found.error) return null;
  return (
    <div className="flex items-start justify-between gap-3 border-b border-line px-4 py-2.5">
      <div role="status" className="text-sm">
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
      <IconButton label="Close the result" onClick={onClose}>
        <X size={16} />
      </IconButton>
    </div>
  );
}

const size = 100;

/** What stands in place of the interface where a route drops traffic on purpose. */
const refusals = ["blackhole", "unreachable", "prohibit"];
const way = (h: Route["hops"][number]) => (h.interface && refusals.includes(h.interface) ? <Tag>{h.interface}</Tag> : mono(h.interface));

export const neighborProtocols = { bgp: "BGP", ospf: "OSPF", ospfv3: "OSPFv3", isis: "IS-IS", rip: "RIP", ripng: "RIPng", bfd: "BFD" };
export const useNeighbors = () => useQuery({ queryKey: ["neighbors"], queryFn: () => take(client.GET("/status/routing")), refetchInterval: 5000, enabled: onFirewall });

/**
 * The routes in force and the candidates, from all sources, live. The firewall
 * searches, sorts and counts, because there can be a million.
 */
export function RoutingTable({ table: fixed, first = main }: { /** The page chooses the table. */ table?: string; /** The table to begin with. */ first?: string }) {
  const [params, setParams] = useSearchParams();
  const asked = useContext(Making);
  const config = useDraft().data?.config;
  const [sort, setSort] = useState("destination");
  const [offset, setOffset] = useState(0);
  const [lookedUp, setLookedUp] = useState("");
  const [again, setAgain] = useState(0);
  const table = fixed ?? params.get("table") ?? first;
  const search = params.get("search") ?? "";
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
  // Only routing protocols have them, so without one the columns say nothing.
  const distances = sort.includes("distance") || routes.some((r) => r.distance !== undefined);
  const ages = sort.includes("age") || routes.some((r) => r.ageSeconds !== undefined);
  return (
    <Panel
      title="Live routing table"
      about={{ doc: "routing#routing-table", text: "The active routes of the kernel (RIB and FIB), live: local addresses, connected networks, static routes, DHCP, and routes of BGP, OSPF, IS-IS and RIP. Candidates take over when a better route goes." }}
      state={<Tag>{tableName(table, vrfs)}</Tag>}
      actions={<LookupForm onAsk={(to) => (to === lookedUp ? setAgain((n) => n + 1) : setLookedUp(to))} />}
      className="mb-4 [--rest:52vh]"
    >
      {fixed === undefined && tables.length > 1 && (
        <div className="border-b border-line px-4 py-2.5">
          {all.length <= 6 ? <Choice label="Routing table" value={table} options={all} onChange={(v) => set("table", v)} /> : <Select label="Routing table" className="max-w-sm" value={table} options={all.map((t) => ({ value: t.value, label: `${t.label} (${t.count.toLocaleString()})` }))} onChange={(v) => set("table", v)} />}
        </div>
      )}
      {lookedUp && <Lookup asked={lookedUp} again={again} table={vrfs.includes(table) ? table : main} onClose={() => setLookedUp("")} />}
      <div className="px-4 pt-2.5">
        <FilterBar f={filters} first={0} placeholder="A network or any words, or protocol:bgp not interface:wg0" />
      </div>
      {live.error && (
        <div className="p-4">
          <Notice tone="bad">{live.error.message}</Notice>
        </div>
      )}
      <Table
        filtered
        head={[head("Network", "destination"), head("Gateway", "gateway"), head("Interface", "interface"), head("Source", "protocol"), ...(distances ? [head("Administrative distance", "distance", false)] : []), head("Metric", "metric", false), ...(ages ? [head("Age", "age", false)] : []), head("State", "state"), ...(table === every ? [head("Table", "table", false)] : [])]}
        empty={live.isPending ? "Loading…" : search ? "No routes match." : "No routes."}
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
                    {way(h)} {!h.active && r.hops.length > 1 && <Tag tone="bad">down</Tag>}
                  </>
                ))}
              </Cell>
              <Cell>{sourceOf(r.protocol)}</Cell>
              {distances && <Cell className={numbers}>{r.distance ?? "—"}</Cell>}
              <Cell className={numbers}>{r.metric ?? "—"}</Cell>
              {ages && <Cell className={numbers}>{r.ageSeconds === undefined ? "—" : r.ageSeconds < 60 ? `${r.ageSeconds} s` : duration(r.ageSeconds)}</Cell>}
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
              <Cell className="whitespace-nowrap">{hops(r, way)}</Cell>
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

/** The card of the dashboards with the routers that this firewall exchanges routes with. */
export function NeighborsCard({ empty }: { empty: (q: { error: Error | null; isPending: boolean }, none: string) => string }) {
  const live = useNeighbors();
  return (
    <div className="h-full overflow-y-auto">
      <Table filtered sorts head={["Neighbor", "Protocol", "State", "Uptime", "Prefixes received"]} empty={empty(live, "No routing neighbors.")}>
        {(live.data ?? []).map((n, i) => (
          <tr key={i}>
            <Cell>{mono(n.neighbor)}</Cell>
            <Cell>{neighborProtocols[n.protocol]}</Cell>
            <Cell>
              <Tag tone={n.up ? "good" : "bad"}>{n.state}</Tag>
            </Cell>
            <Cell className="whitespace-nowrap">{n.uptimeSeconds === undefined ? "—" : duration(n.uptimeSeconds)}</Cell>
            <Cell className="tabular-nums">{n.received?.toLocaleString() ?? "—"}</Cell>
          </tr>
        ))}
      </Table>
    </div>
  );
}
