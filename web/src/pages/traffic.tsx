import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, Cable, Pause, Play, Trash2 } from "lucide-react";
import { type KeyboardEvent, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { client, take, useAction, useRights } from "../api";
import { Bar, colors, useSize } from "../charts";
import { ColumnFilter, FilterBar, type FilterField, type Filters } from "../filters";
import { type Band, type Box, others, type Path, sankey } from "../sankey";
import type { components } from "../schema";
import { logPage, toggle, word } from "../search";
import { Button, bytes, Cell, Choice, Dialog, Notice, PageHead, Panel, rate, SortHead, Table, Tag } from "../ui";
import { useApps } from "./apps";
import { Act, Actions } from "./dashboard";

type Flow = components["schemas"]["Flow"];

const where = (address: string, port?: number) => (port === undefined ? address : address.includes(":") ? `[${address}]:${port}` : `${address}:${port}`);
const numbers = "whitespace-nowrap tabular-nums";
/** Keeps IPv4 on one line, and breaks a long IPv6 address instead of making the table wider than the screen. */
const addresses = "font-mono text-xs wrap-anywhere";

/** Asks before it ends every connection. */
function EndAll({ onClose }: { onClose: () => void }) {
  const clear = useAction(() => take(client.DELETE("/status/connections")));
  return (
    <Dialog title="Clear all sessions?" about={{ doc: "monitoring#live-traffic", text: "Deletes the session table (connection tracking). Policies are evaluated for new connections, and those that were already allowed continue until they close. After clearing, all connections are evaluated again." }} onClose={onClose}>
      <p>Calls, downloads and games in progress stop. Most programs connect again by themselves.</p>
      {clear.error && <Notice tone="bad">{clear.error.message}</Notice>}
      <div className="mt-4 flex justify-end gap-2">
        <Button onClick={onClose}>Cancel</Button>
        <Button look="danger" disabled={clear.isPending} onClick={() => clear.mutate(undefined, { onSuccess: onClose })}>
          Clear sessions
        </Button>
      </div>
    </Dialog>
  );
}

const countryNames = new Intl.DisplayNames(["en"], { type: "region" });
const country = (code: string) => (/^[A-Z]{2}$/i.test(code) ? (countryNames.of(code.toUpperCase()) ?? code) : code);

const device = (f: Flow) => f.deviceName ?? f.device;
/** What an app is called in a search, which for an unknown one is its protocol and port. */
const purpose = (f: Flow) => f.app ?? (f.port ? `${f.protocol} ${f.port}` : f.protocol);
const place = (f: Flow): [field: string, value: string] => (f.country ? ["country", f.country] : f.to && (f.direction === "between" || f.direction === "firewall") ? ["to", f.to] : ["destination", f.host ?? f.peer]);

const ink = ["var(--color-part-2)", "var(--color-part-3)", "var(--color-part-5)", "var(--color-part-4)", "var(--color-part-1)"];
const grey = "var(--color-soft)";

/** Gives each app a colour that it keeps while the page is open. The busiest come first and get different ones. */
function useColours(apps: string[]) {
  const had = useRef(new Map<string, string>());
  for (const a of apps) {
    if (had.current.has(a)) continue;
    const used = ink.map((c) => apps.filter((x) => had.current.get(x) === c).length);
    had.current.set(a, ink[used.indexOf(Math.min(...used))]!);
  }
  return (app: string) => (apps.includes(app) ? had.current.get(app)! : grey);
}

const high = 320;
const most = 8;
const box = 10;

/** Who uses what and where that goes. A band is as wide as its speed, both ways together. */
function Diagram({ flows, title, colour, order, search, onSearch }: { flows: Flow[]; title: (app: string) => string; colour: (app: string) => string; order: { current: string[][] }; search: string; onSearch: (v: string) => void }) {
  const size = useSize();
  // Without the space at the sides.
  const width = size.width - 24;
  const { boxes, bands } = useMemo(() => {
    const paths = flows.map((f): Path => ({ names: [device(f), purpose(f), place(f).join(":")], value: f.receiveBitsPerSecond + f.sendBitsPerSecond }));
    const s = sankey(paths, high, most, order.current);
    order.current = s.order;
    return s;
  }, [flows]);
  const edge = Math.min(260, width * 0.27);
  const x = [edge, width / 2 - 45, width - edge];
  const name = (b: { name: string; column: number; rest?: number }) =>
    b.name === others ? `${b.rest} more` : b.column === 1 ? title(b.name) : b.column === 2 ? (b.name.startsWith("country:") ? country(b.name.slice(8)) : b.name === "to:firewall" ? "This firewall" : b.name.slice(b.name.indexOf(":") + 1)) : b.name;
  const ask = (n: string, column: number) => {
    const at = n.indexOf(":");
    return n === others ? undefined : column === 0 ? word("device", n) : column === 1 ? word("app", n) : word(n.slice(0, at), n.slice(at + 1));
  };
  const pick = (words: (string | undefined)[]) => {
    const all = words.filter((w) => w !== undefined);
    if (!all.length) return {};
    const go = () => onSearch(all.reduce(toggle, search));
    return { role: "button", tabIndex: 0, className: "cursor-pointer outline-none [&:is(:hover,:focus-visible)]:brightness-125 focus-visible:underline", onClick: go, onKeyDown: (e: KeyboardEvent) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), go()) };
  };
  const boxOf = (n: string, column: number) => boxes.find((b) => b.name === n && b.column === column)!;
  const band = (b: Band) => {
    const [from, to] = [x[b.column]! + box, x[b.column + 1]!];
    const half = (from + to) / 2;
    const says = `${name(boxOf(b.from, b.column))} → ${name(boxOf(b.to, b.column + 1))}: ${rate(b.value)}`;
    return (
      <g key={`${b.column} ${b.from} ${b.to}`} aria-label={says} {...pick([ask(b.from, b.column), ask(b.to, b.column + 1)])}>
        <title>{says}</title>
        <path className="transition-[stroke-opacity] [g:is(:hover,:focus-visible)>&]:[stroke-opacity:0.55]" d={`M${from},${b.y0}C${half},${b.y0} ${half},${b.y1} ${to},${b.y1}`} fill="none" stroke={b.middle === others ? grey : colour(b.middle)} strokeOpacity={0.3} strokeWidth={Math.max(1, b.height)} />
      </g>
    );
  };
  const node = (b: Box) => {
    const left = b.column === 0;
    const room = (b.column === 1 ? x[2]! - x[1]! - 60 : edge) - box - 12;
    const speed = rate(b.value);
    // About the width of a letter. What does not fit ends in dots, and the title has it all.
    const letters = Math.max(4, Math.floor((room - speed.length * 7 - 8) / 6.9));
    const whole = name(b);
    return (
      <g key={`${b.column} ${b.name}`} aria-label={`${whole}: ${speed}`} {...pick([ask(b.name, b.column)])}>
        <title>{`${whole}: ${speed}`}</title>
        {/* The name and the gap next to it can be clicked too. */}
        <rect x={left ? 0 : x[b.column]!} y={b.y + b.height / 2 - 9} width={left ? edge : Math.min(room + box, (speed.length + Math.min(letters, whole.length)) * 7.5 + 30)} height={18} fill="transparent" />
        <rect x={x[b.column]!} y={b.y} width={box} height={b.height} rx={2} fill={b.column === 1 ? (b.name === others ? grey : colour(b.name)) : "var(--az-text-2)"} />
        <text x={left ? x[0]! - 8 : x[b.column]! + box + 8} y={b.y + b.height / 2} dominantBaseline="central" textAnchor={left ? "end" : "start"} fontSize={13} fontWeight={500} fill="var(--color-ink)" stroke="var(--color-panel)" strokeWidth={b.column === 1 ? 4 : 0} strokeLinejoin="round" paintOrder="stroke">
          {whole.length > letters ? `${whole.slice(0, letters - 1)}…` : whole}
          <tspan dx={7} fontWeight={400} fill="var(--color-soft)">{speed}</tspan>
        </text>
      </g>
    );
  };
  return (
    <div ref={size.ref} className="px-3 pt-2 pb-3">
      <div aria-hidden className="relative mb-1 h-4 text-xs text-soft">
        <span className="absolute -translate-x-full" style={{ left: x[0]! - 8 }}>Device</span>
        <span className="absolute" style={{ left: x[1]! + box + 8 }}>Application</span>
        <span className="absolute" style={{ left: x[2]! + box + 8 }}>Destination</span>
      </div>
      {width > 0 && (
        <svg role="group" aria-label="Traffic by device, application and destination" width={width} height={high} viewBox={`0 0 ${width} ${high}`} className="block tabular-nums">
          {bands.map(band)}
          {boxes.map(node)}
          {!boxes.length && <text x={width / 2} y={high / 2} textAnchor="middle" fontSize={13} fill="var(--color-soft)">Waiting for traffic</text>}
        </svg>
      )}
    </div>
  );
}

const flowFields: FilterField[] = [
  { field: "device", label: "Device" },
  { field: "user", label: "User" },
  { field: "app", label: "Application" },
  { field: "destination", label: "Destination", hint: "Name, address or network" },
  { field: "country", label: "Country", show: country },
  { field: "address", label: "Source or destination", hint: "Address or network" },
  { field: "port", label: "Destination port", hint: "Such as 443 or >1023" },
  { field: "protocol", label: "Protocol" },
  { field: "policy", label: "Policy" },
  { field: "from", label: "Source zone" },
  { field: "to", label: "Destination zone" },
  { field: "receive", label: "RX rate", hint: "Such as >10M, in bits per second" },
  { field: "send", label: "TX rate", hint: "Such as >10M, in bits per second" },
];

/** What a view shares with the page around it. */
type View = { search: string; sort?: string; live: boolean; onSearch: (v: string) => void; onSort: (v: string) => void; tabs: React.ReactNode };

function useFlows(live: boolean, search: string, sort?: string) {
  const query = { search: search || undefined, sort };
  return useQuery({ queryKey: ["flows", query], queryFn: () => take(client.GET("/status/flows", { params: { query } })), refetchInterval: live ? 2000 : false, placeholderData: keepPreviousData, retry: false });
}

function Speed({ value, top, color, label }: { value: number; top: number; color: string; label: string }) {
  return (
    <span className="flex items-center gap-2">
      <span className="w-20 shrink-0">{rate(value)}</span>
      <span className="min-w-8 flex-1 max-2xl:hidden">
        <Bar share={value / Math.max(1, top)} color={color} label={label} />
      </span>
    </span>
  );
}

function Flows({ search, sort = "-speed", live, onSearch, onSort, tabs }: View) {
  const list = useFlows(live, search, sort);
  const apps = useApps().data?.apps;
  const titles = useMemo(() => new Map(apps?.map((a) => [a.name, a.title])), [apps]);
  const title = (app: string) => titles.get(app) ?? app;
  const flows = list.data?.flows ?? [];
  const sums = new Map<string, number>();
  for (const f of flows) sums.set(purpose(f), (sums.get(purpose(f)) ?? 0) + f.receiveBitsPerSecond + f.sendBitsPerSecond);
  const colour = useColours([...sums].sort((a, b) => b[1] - a[1]).slice(0, sums.size > most ? most - 1 : most).map(([a]) => a));
  const order = useRef<string[][]>([]);
  const filters: Filters = {
    fields: flowFields.map((f) => (f.field === "app" ? { ...f, show: title } : f)),
    search,
    onChange: onSearch,
    about: "flows",
    load: async (field, rest) => {
      const l = await take(client.GET("/status/flows", { params: { query: { search: rest || undefined, values: 200 } } }));
      const of = (k: string) => l.top?.find((t) => t.field === k)?.values ?? [];
      return field === "address" ? of("destination") : of(field);
    },
  };
  const head = (label: string, field: string, down = false, filtered = true) => (
    <SortHead label={label} field={field} by={sort} down={down} onSort={onSort}>
      {filtered && <ColumnFilter f={filters} field={field} />}
    </SortHead>
  );
  const fastest = (of: (f: Flow) => number) => flows.reduce((n, f) => Math.max(n, of(f)), 0);
  const [rx, tx] = [fastest((f) => f.receiveBitsPerSecond), fastest((f) => f.sendBitsPerSecond)];
  const users = flows.some((f) => f.user);
  return (
    <>
      <FilterBar f={filters} first={0} placeholder="Device, app, website, address or port">
        {tabs}
      </FilterBar>
      {list.error && <Notice tone="bad">{list.error.message}</Notice>}
      <div className="space-y-3">
        {flows.length > 0 && (
          <Panel className="max-sm:hidden">
            <Diagram flows={flows} title={title} colour={colour} order={order} search={search} onSearch={onSearch} />
          </Panel>
        )}
        <Panel className="[--rest:545px]">
          <Table
            filtered
            head={[head("Device", "device"), ...(users ? [head("User", "user")] : []), head("Application", "app"), head("Destination", "destination"), head("Country", "country"), head("Policy", "policy"), head("RX", "receive", true, false), head("TX", "send", true, false), "Total", ""]}
            empty={list.isPending || !list.data?.connections ? (live ? "Measuring. Traffic shows here within a few seconds." : "Nothing was measured.") : "No traffic matches."}
          >
            {flows.map((f) => (
              <tr key={[f.device, purpose(f), f.protocol, f.port, f.host ?? f.peer, f.policy, f.from, f.to, f.direction].join(" ")}>
                <Cell className="max-w-48 truncate font-medium"><span title={f.device}>{device(f)}</span></Cell>
                {users && <Cell className="max-w-32 truncate">{f.user}</Cell>}
                <Cell className="whitespace-nowrap">
                  <span className="inline-flex items-center gap-2">
                    <span aria-hidden className="size-2 shrink-0 rounded-[2px]" style={{ background: colour(purpose(f)) }} />
                    {title(purpose(f))}
                  </span>
                </Cell>
                <Cell className="max-w-80 truncate max-2xl:max-w-40"><span title={[f.host, where(f.peer, f.port)].filter(Boolean).join(", ")}>{f.to === "firewall" && f.direction === "firewall" ? "This firewall" : (f.host ?? f.peer)}</span></Cell>
                <Cell className="whitespace-nowrap">{f.country ? country(f.country) : f.direction === "between" ? <span className="text-soft">{f.to ?? "Inside"}</span> : null}</Cell>
                <Cell className="max-w-48 truncate">{f.policy}</Cell>
                <Cell className={`${numbers} 2xl:w-52`}><Speed value={f.receiveBitsPerSecond} top={rx} color={colors.receive} label="RX rate" /></Cell>
                <Cell className={`${numbers} 2xl:w-52`}><Speed value={f.sendBitsPerSecond} top={tx} color={colors.send} label="TX rate" /></Cell>
                <Cell className={numbers}>{bytes(f.receivedBytes + f.sentBytes)}</Cell>
                <Cell>
                  <Link className="text-xs" to={logPage(`address:${f.device} address:${f.peer}`)}>
                    Log
                  </Link>
                </Cell>
              </tr>
            ))}
          </Table>
          {list.data && list.data.total > flows.length && <p className="border-t border-line px-4 py-2 text-xs text-soft">The first {flows.length} of {list.data.total.toLocaleString()}. Filters find the others.</p>}
        </Panel>
      </div>
    </>
  );
}

const sessionFields: FilterField[] = [
  { field: "device", label: "Device" },
  { field: "source", label: "Source", hint: "Address or network, such as 192.168.1.0/24" },
  { field: "destination", label: "Destination", hint: "Address or network, such as 203.0.113.0/24" },
  { field: "port", label: "Destination port", hint: "Such as 443 or >1023" },
  { field: "protocol", label: "Protocol" },
  { field: "state", label: "State", show: (v) => v.toLowerCase() },
  { field: "address", label: "Source or destination", hint: "Address or network" },
  { field: "tag", label: "Traffic tag" },
  { field: "bandwidth", label: "Bandwidth" },
  { field: "received", label: "Received", hint: "Such as >10MB or <1k" },
  { field: "sent", label: "Sent", hint: "Such as >10MB or <1k" },
];

/** The session table, also what carries nothing at the moment. */
function Sessions({ search, sort = "-traffic", live, onSearch, onSort, tabs, own }: View & { own: boolean }) {
  const [limit, setLimit] = useState(200);
  const list = useSessions(live, { search: search || undefined, sort, limit, own });
  const rows = list.data?.connections ?? [];
  // Few connections have these, so the columns are there only when one does.
  const tags = sort.endsWith("tag") || rows.some((c) => c.tag);
  const bandwidths = sort.endsWith("bandwidth") || rows.some((c) => c.bandwidth);
  const filters: Filters = {
    fields: sessionFields,
    search,
    onChange: onSearch,
    about: "connections",
    load: async (field, rest) => {
      const l = await take(client.GET("/status/connections", { params: { query: { search: rest || undefined, limit: 1, values: 200, own } } }));
      const of = (k: string) => l.top?.find((t) => t.field === k)?.values ?? [];
      if (field !== "address") return of(field);
      const sums = new Map<string, number>();
      for (const v of [...of("source"), ...of("destination")]) sums.set(v.value, (sums.get(v.value) ?? 0) + v.count);
      return [...sums].map(([value, count]) => ({ value, count })).sort((a, b) => b.count - a.count);
    },
  };
  const head = (label: string, field: string, down = false, filtered = true) => (
    <SortHead label={label} field={field} by={sort} down={down} onSort={onSort}>
      {filtered && <ColumnFilter f={filters} field={field} />}
    </SortHead>
  );
  return (
    <>
      <FilterBar f={filters} first={0} placeholder="Any words, or (device:tablet or port:443) not protocol:udp received:>10MB">
        {tabs}
      </FilterBar>
      <Panel title="Sessions" hush className="[--rest:220px]">
        {list.error && (
          <div className="p-4">
            <Notice tone="bad">{list.error.message}</Notice>
          </div>
        )}
        <Table filtered head={[head("Device", "device"), head("Source", "source"), head("Destination", "destination"), head("Port", "port"), head("Sent", "sent", true, false), head("Received", "received", true, false), head("State", "state"), ...(tags ? [head("Tag", "tag")] : []), ...(bandwidths ? [head("Bandwidth", "bandwidth")] : []), ""]} empty={list.isPending ? "Loading…" : "No connections match."}>
          {rows.map((c, i) => (
            <tr key={i}>
              <Cell className="max-w-40 truncate">{c.deviceName ?? (c.own && <span className="text-soft">This firewall</span>)}</Cell>
              <Cell className={addresses}>
                <p className="min-w-38">{where(c.source, c.sourcePort)}</p>
                {c.translatedSource && <p className="text-soft">as {c.translatedSource}</p>}
              </Cell>
              <Cell className={addresses}>
                <p className="min-w-28">{c.destination}</p>
                {c.translatedDestination && <p className="text-soft">to {c.translatedDestination}</p>}
              </Cell>
              <Cell className={numbers}>{[c.protocol, c.destinationPort].filter(Boolean).join(" ")}</Cell>
              <Cell className={numbers}>{bytes(c.sentBytes)}</Cell>
              <Cell className={numbers}>{bytes(c.receivedBytes)}</Cell>
              <Cell>{c.fastPath ? <Tag tone="good">flow offload</Tag> : c.state ? <Tag>{c.state.toLowerCase()}</Tag> : null}</Cell>
              {tags && <Cell>{c.tag && <Tag mono>{c.tag}</Tag>}</Cell>}
              {bandwidths && <Cell>{c.bandwidth && <Tag mono>{c.bandwidth}</Tag>}</Cell>}
              <Cell>
                <Link className="text-xs" to={logPage([word("source", c.source), word("destination", c.destination)].join(" "))}>
                  Log
                </Link>
              </Cell>
            </tr>
          ))}
        </Table>
        {list.data && list.data.total > list.data.connections.length && (
          <p className="border-t border-line px-4 py-2 text-xs text-soft">
            The first {list.data.connections.length} of {list.data.total.toLocaleString()} connections.{" "}
            {limit < 2000 && (
              <button type="button" className="text-link hover:underline" onClick={() => setLimit(limit * 3)}>
                Show more
              </button>
            )}
          </p>
        )}
      </Panel>
    </>
  );
}

const useSessions = (live: boolean, query: { search?: string; sort?: string; limit: number; own: boolean }) =>
  useQuery({ queryKey: ["connections", query], queryFn: () => take(client.GET("/status/connections", { params: { query } })), refetchInterval: live ? 5000 : false, placeholderData: keepPreviousData, retry: false });

export function LiveTraffic() {
  const [params, setParams] = useSearchParams();
  // Links name an address, a port and so on by themselves. Only sessions have a tag.
  const search = [params.get("search"), ...["address", "port", "protocol", "tag"].map((k) => params.get(k) && word(k, params.get(k)!))].filter(Boolean).join(" ");
  const view = params.get("view") === "sessions" || params.has("tag") ? "sessions" : "flows";
  const own = params.has("own");
  const sort = params.get("sort") ?? undefined;
  const set = (change: Record<string, string | undefined>) => {
    const now = { search, sort, view: view === "sessions" ? view : undefined, own: own ? "yes" : undefined, ...change };
    setParams(Object.fromEntries(Object.entries(now).filter((x): x is [string, string] => !!x[1])), { replace: true });
  };
  const { operate } = useRights();
  const [live, setLive] = useState(true);
  const [ending, setEnding] = useState(false);
  const all = useFlows(live, "").data;
  const shared: View = {
    search, sort, live, onSearch: (v) => set({ search: v }), onSort: (v) => set({ sort: v }),
    // The two have other fields to sort by and to search.
    tabs: <Choice label="What to show" value={view} options={[{ value: "flows", label: "Now" }, { value: "sessions", label: "Sessions" }]} onChange={(v) => set({ view: v === "sessions" ? v : undefined, sort: undefined, search: undefined, own: undefined })} />,
  };
  const line = (Icon: typeof ArrowDown, color: string, label: string, value = 0) => {
    const [n, unit] = rate(value).split(" ");
    return (
      <span className="flex items-center gap-1.5 whitespace-nowrap" aria-label={`${label}: ${n} ${unit}`} title={`${label}, all devices to and from the internet`}>
        <Icon size={17} aria-hidden style={{ color }} />
        <span className="min-w-9 text-right text-xl font-semibold tabular-nums">{n}</span> <span className="min-w-11 text-sm text-soft">{unit}</span>
      </span>
    );
  };
  return (
    <>
      <PageHead title="Live traffic">
        {line(ArrowDown, colors.receive, "RX", all?.receiveBitsPerSecond)}
        {line(ArrowUp, colors.send, "TX", all?.sendBitsPerSecond)}
        {all && (
          <span className="mx-1.5 text-sm text-soft tabular-nums">
            {all.devices.toLocaleString()} {all.devices === 1 ? "device" : "devices"} active
          </span>
        )}
        <Button onClick={() => setLive(!live)}>
          {live ? <Pause size={16} /> : <Play size={16} />} {live ? "Pause" : "Follow"}
        </Button>
        {(operate || view === "sessions") && (
          <Actions label="More actions">
            {(close) => (
              <>
                {view === "sessions" && (
                  <Act icon={Cable} onClick={() => (set({ own: own ? undefined : "yes" }), close())}>
                    {own ? "Hide" : "Show"} loopback and local sessions
                  </Act>
                )}
                {operate && (
                  <Act icon={Trash2} onClick={() => (setEnding(true), close())}>
                    Clear all sessions
                  </Act>
                )}
              </>
            )}
          </Actions>
        )}
      </PageHead>
      {view === "sessions" ? <Sessions key="sessions" {...shared} own={own} /> : <Flows key="flows" {...shared} />}
      {ending && <EndAll onClose={() => setEnding(false)} />}
    </>
  );
}
