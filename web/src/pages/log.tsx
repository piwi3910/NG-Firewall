import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Ban, Bell, Check, Filter, FilterX, Pause, Play, ShieldPlus, X } from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { client, type Event, take, useDraft, useRights, useStatus } from "../api";
import { colors, Legend, TimeChart } from "../charts";
import { askFor, groupOf, hintFor, isPart, keepLog, type Part, parts, settingsOf } from "../logs";
import { Select } from "../picker";
import { openAt } from "../policy";
import { RuleDialog, type Seen, seenIn } from "../rule";
import { live as onFirewall } from "../scope";
import { ColumnFilter, FilterBar, type FilterField, type Filters } from "../filters";
import { NearMenu } from "../near";
import { asks, both, toggle, word } from "../search";
import { Button, bytes, IconButton, Notice, PageHead, SortHead, Tag } from "../ui";

const kinds = [
  { value: "", label: "Logging settings" },
  { value: "connection", label: "All traffic" },
  { value: "policy", label: "Policies" },
  { value: "ips", label: "Attacks" },
  { value: "malware", label: "Malware" },
  { value: "threat", label: "Threats" },
  { value: "web", label: "Web firewall" },
  { value: "service", label: "All services" },
  { value: "system", label: "System events" },
] as const;
type Kind = Exclude<(typeof kinds)[number]["value"], "">;

/** The menu that says what the log shows: traffic, or one of the services. */
function Show({ kind, part, onChange }: { kind: string; part?: Part; onChange: (q: { kind: string; part: string }) => void }) {
  const go = useNavigate();
  const { manage } = useRights();
  const config = useDraft().data?.config;
  const counts = useQuery({ queryKey: ["event-parts"], queryFn: () => take(client.GET("/events/summary", { params: { query: { kind: "service", values: 200 } } })), staleTime: 60_000, enabled: onFirewall });
  const found = counts.data?.top.find((t) => t.field === "part")?.values;
  const note = (p: Part) => found && (found.find((v) => v.value === p)?.count.toLocaleString() ?? "nothing yet");
  const elsewhere = [
    ...(config?.dnsFilter?.enabled ? [{ value: "/dns-activity", label: "DNS queries", group: groupOf("dns") }] : []),
    ...(config?.aiGateway?.enabled ? [{ value: "/ai-usage", label: "AI requests", group: groupOf("ai-gateway") }] : []),
  ];
  const options = [
    ...kinds.map((k) => ({ value: k.value as string, label: k.label as string, group: k.value === "service" || k.value === "system" ? "Services" : "Traffic" })),
    ...(Object.keys(parts) as Part[]).filter((p) => p !== "changes" || manage).map((p) => ({ value: `part:${p}`, label: parts[p].label, group: groupOf(p), note: note(p) })),
    ...elsewhere,
  ];
  return (
    <Select
      label="Show"
      className="w-auto! max-md:w-full!"
      value={part ? `part:${part}` : kind}
      options={options}
      onChange={(v) => {
        const p = v.replace(/^part:/, "");
        if (v.startsWith("/")) void go(v);
        else if (v !== p && isPart(p)) onChange({ part: p, kind: askFor(p).kind ?? "" });
        else onChange({ kind: v, part: "" });
      }}
    />
  );
}

const times = [
  { value: "", label: "Any time" },
  { value: "commit", label: "Since the last commit" },
  { value: "15", label: "Last 15 minutes" },
  { value: "60", label: "Last hour" },
  { value: "360", label: "Last 6 hours" },
  { value: "1440", label: "Last 24 hours" },
  { value: "10080", label: "Last 7 days" },
  { value: "44640", label: "Last 31 days" },
];

const tones = { allow: "good", deny: "bad", reject: "bad", alert: "warn", block: "bad", continue: "plain" } as const;
const levels = { info: "plain", warning: "warn", error: "bad" } as const;
const results = { decrypted: "decrypted", checked: "certificate checked", passed: "not decrypted", stopped: "stopped" };
const end = (address?: string, port?: number) => (address ? (port ? (address.includes(":") ? `[${address}]:${port}` : `${address}:${port}`) : address) : "—");

export const Result = ({ e }: { e: Event }) => (e.level ? <Tag tone={levels[e.level]}>{e.level === "info" ? "message" : e.level}</Tag> : e.action ? <Tag tone={tones[e.action]}>{e.action === "continue" ? "log only" : e.action}</Tag> : <Tag>system</Tag>);

type Query = { kind?: Kind; part?: Part; search?: string; since?: string; until?: string; sort?: string };
const page = 200;
const most = 2000; // rows in the browser

/** The events that match, the newest first, with new ones as they come. */
function useEvents(query: Query, back: string, live: boolean) {
  const key = JSON.stringify([query, back]);
  const [state, setState] = useState<{ key: string; list: Event[]; more: boolean; error?: string }>({ key: "", list: [], more: false });
  const [older, setOlder] = useState(false);
  const now = useRef(state);
  now.current = state;
  // The time that a range such as the last hour begins moves on.
  const ask = (rest: { after?: number; before?: number; limit: number }) => take(client.GET("/events", { params: { query: { ...query, since: back ? new Date(Date.now() - Number(back) * 60_000).toISOString() : query.since, ...rest } } }));
  useEffect(() => {
    let over = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const run = async () => {
      const old = now.current.key === key ? now.current : undefined;
      try {
        // Sorted by something else, new entries can belong anywhere.
        const last = query.sort ? undefined : old?.list[0]?.id;
        const list = await ask(last ? { after: last, limit: 1000 } : { limit: query.sort ? Math.max(page, old?.list.length ?? 0) : page });
        if (over) return;
        setState((s) => (last && s.key === key ? (list.length || s.error ? { key, list: [...list, ...s.list].slice(0, most), more: s.more || s.list.length + list.length > most } : s) : { key, list, more: list.length >= page && !(query.sort && list.length >= 1000) }));
      } catch (e) {
        if (over) return;
        setState((s) => ({ ...(s.key === key ? s : { key, list: [], more: false }), error: (e as Error).message }));
      }
      if (live) timer = setTimeout(run, query.sort ? 5000 : 1500);
    };
    // Paused, the first answer still has to come.
    if (live || now.current.key !== key) void run();
    return () => {
      over = true;
      clearTimeout(timer);
    };
  }, [key, live]);
  const more = async () => {
    const last = state.list.at(-1);
    if (older || !last || !state.more || state.list.length >= most) return;
    setOlder(true);
    try {
      if (query.sort) {
        const limit = Math.min(1000, state.list.length + page);
        const list = await ask({ limit });
        setState((s) => (s.key === key ? { ...s, list, more: list.length === limit && limit < 1000 } : s));
        setOlder(false);
        return;
      }
      const list = await ask({ before: last.id, limit: page });
      setState((s) => (s.key === key && s.list.at(-1)?.id === last.id ? { ...s, list: [...s.list, ...list], more: list.length === page } : s));
    } catch {
      // The next look at the end asks again.
    }
    setOlder(false);
  };
  return { list: state.list, error: state.error, pending: state.key !== key, more };
}

/** The time, with the day when it is not today. */
function moment(iso: string) {
  const d = new Date(iso);
  const time = { hour: "2-digit", minute: "2-digit", second: "2-digit" } as const;
  return d.toDateString() === new Date().toDateString() ? d.toLocaleTimeString(undefined, time) : d.toLocaleString(undefined, { month: "short", day: "numeric", ...time });
}

/** What an entry says beyond its columns. */
const says = (e: Event) => e.signature ?? e.text ?? (e.url || e.serverName) ?? (e.list ? `on the list ${e.list}` : e.request);

const shownAction = (v: string) => ({ continue: "log only", blocked: "any, blocked" })[v] ?? v;
const partField: FilterField = { field: "part", label: "System service", show: (v) => (isPart(v) ? parts[v].label : v) };
const serviceFields: FilterField[] = [
  { field: "level", label: "Level", show: (v) => (v === "info" ? "message" : v) },
  { ...partField, label: "Service" },
  { field: "name", label: "Subject" },
  { field: "user", label: "User" },
  { field: "source", label: "Source", hint: "Address or network" },
  { field: "event", label: "Event type" },
];
const fields: FilterField[] = [
  { field: "action", label: "Result", show: shownAction },
  { field: "source", label: "Source", hint: "Address or network, such as 192.168.1.0/24" },
  { field: "destination", label: "Destination", hint: "Address or network, such as 203.0.113.0/24" },
  { field: "port", label: "Port", hint: "Such as 443 or >1023" },
  { field: "app", label: "App" },
  { field: "policy", label: "Policy", show: (v) => (v === "none" ? "no matching policy" : v) },
  { field: "device", label: "Device" },
  { field: "site", label: "Website", hint: "Such as example.com or exam*" },
  { field: "user", label: "User" },
  { field: "address", label: "Source or destination", hint: "Address or network" },
  { field: "protocol", label: "Protocol" },
  { field: "server", label: "Server" },
  { field: "country", label: "Country" },
  { field: "from", label: "From zone" },
  { field: "to", label: "To zone" },
  { field: "interface", label: "Interface" },
  { field: "in", label: "Ingress interface" },
  { field: "out", label: "Egress interface" },
  { field: "keyword", label: "Keyword" },
  { field: "severity", label: "Severity" },
  { field: "category", label: "Category" },
  { field: "signature", label: "Signature" },
  { field: "service", label: "Published service" },
  { field: "list", label: "List" },
  { field: "webfilter", label: "Web filter" },
  { field: "filetype", label: "File type" },
  { field: "decryption", label: "SSL inspection", show: (v) => results[v as keyof typeof results] ?? v },
  partField,
  { field: "event", label: "Event type" },
  { field: "name", label: "Subject" },
  { field: "url", label: "File" },
];

/** A column. The value is what a filter on a cell asks for. */
type Column = { head: string; field: string; down?: boolean; filter?: string; value?: (e: Event) => string | undefined; className?: string; cell: (e: Event) => ReactNode };
const mono = "font-mono";
const columns: Column[] = [
  { head: "Result", field: "action", filter: "action", value: (e) => e.action, cell: (e) => <Result e={e} /> },
  {
    head: "Source", field: "source", filter: "source", value: (e) => e.source, className: "max-w-60 truncate",
    cell: (e) => (e.source ? <>{e.deviceName && e.direction !== "in" && <span className="font-medium text-ink">{e.deviceName} </span>}<span className={mono}>{e.source}</span></> : null),
  },
  {
    head: "Destination", field: "destination", filter: "destination", value: (e) => e.destination, className: "max-w-60 truncate",
    cell: (e) => (e.kind === "web" ? e.service : <>{e.deviceName && e.direction === "in" && <span className="font-medium text-ink">{e.deviceName} </span>}<span className={mono}>{e.destination}</span></>),
  },
  { head: "Port", field: "port", filter: "port", value: (e) => e.destinationPort?.toString(), cell: (e) => <span className="tabular-nums">{[e.protocol, e.destinationPort].filter(Boolean).join(" ")}</span> },
  { head: "App", field: "app", filter: "app", value: (e) => e.app, className: "max-w-36 truncate", cell: (e) => e.app ?? e.application },
  { head: "Policy", field: "policy", filter: "policy", value: (e) => e.policy ?? (e.kind === "policy" || e.kind === "connection" ? "none" : undefined), className: "max-w-44 truncate", cell: (e) => e.policy ?? (e.kind === "policy" || e.kind === "connection" ? <span className="text-soft">none matched</span> : "") },
  { head: "Keyword", field: "keyword", filter: "keyword", value: (e) => e.keyword, className: "max-w-32 truncate", cell: (e) => e.keyword },
  { head: "Interfaces", field: "in", filter: "interface", value: (e) => e.in, className: mono, cell: (e) => [e.in, e.out].filter(Boolean).join(" → ") },
];
/** What the last column filters by depends on what the entries are about. */
const details: Record<string, string> = { connection: "site", policy: "site", ips: "signature", malware: "url", threat: "list", web: "signature", system: "name" };

export function Log() {
  const [params, setParams] = useSearchParams();
  const { operate } = useRights();
  const [live, setLive] = useState(true);
  const [search, range, chosen, to] = ["search", "back", "from", "to"].map((k) => params.get(k) ?? "") as [string, string, string, string];
  // It moves on with each commit, so that one sees what the newest change does.
  const committed = useStatus().data?.version.time ?? "";
  const since = range === "commit";
  const [back, from] = since ? ["", committed] : [range, chosen];
  useEffect(() => keepLog(params), [params]);
  const kind = kinds.find((k) => k.value === params.get("kind"))?.value ?? "";
  const part = isPart(params.get("part")) ? (params.get("part") as Part) : undefined;
  // These say something in words, and not where traffic went.
  const services = kind === "service" || !!part;
  const set = (change: Record<string, string>) =>
    setParams(
      (old) => {
        const q = new URLSearchParams(old);
        for (const [k, v] of Object.entries(change)) v ? q.set(k, v) : q.delete(k);
        return q;
      },
      { replace: true },
    );
  const sort = params.get("sort") ?? "";
  const filter = (w: string) => set({ search: toggle(search, w), event: "" });
  const ranged = (o: Query) => ({ ...o, since: back ? new Date(Date.now() - Number(back) * 60_000).toISOString() : o.since });
  const query: Query = { kind: kind || undefined, part, search: search || undefined, since: from || undefined, until: to || undefined };
  const ordered = { ...query, sort: sort || undefined };
  const events = useEvents(ordered, back, live && !to);
  const summary = useQuery({
    queryKey: ["event-summary", query, back],
    queryFn: () => take(client.GET("/events/summary", { params: { query: ranged(query) } })),
    refetchInterval: live && !to ? 5000 : false,
    placeholderData: keepPreviousData,
  });
  const bars = summary.data?.bars ?? [];
  const series = services ? [{ label: "Messages", color: colors.send, values: bars.map((b) => b.blocked + b.allowed + b.other) }] : [
    { label: "Blocked", color: colors.stopped, values: bars.map((b) => b.blocked) },
    { label: "Allowed", color: colors.receive, values: bars.map((b) => b.allowed) },
    { label: "Other", color: colors.send, values: bars.map((b) => b.other) },
  ];

  const filters: Filters = {
    fields: services ? serviceFields : fields,
    search,
    onChange: (v) => set({ search: v, event: "" }),
    about: ["log", kind, part, back, from, to],
    load: async (field, rest) => {
      const s = await take(client.GET("/events/summary", { params: { query: { ...ranged(query), search: rest || undefined, values: 200 } } }));
      const of = (k: string) => s.top.find((t) => t.field === k)?.values ?? [];
      if (field === "action") return [...(of(field).some((v) => ["deny", "reject", "block"].includes(v.value)) ? [{ value: "blocked", count: 0 }] : []), ...of(field)];
      if (field !== "interface" && field !== "address") return of(field);
      const sums = new Map<string, number>();
      for (const v of field === "address" ? [...of("source"), ...of("destination")] : [...of("in"), ...of("out")]) sums.set(v.value, (sums.get(v.value) ?? 0) + v.count);
      return [...sums].map(([value, count]) => ({ value, count })).sort((a, b) => b.count - a.count);
    },
  };

  // While someone reads further down, new rows wait, so nothing moves away.
  const box = useRef<HTMLDivElement>(null);
  const [top, setTop] = useState<number | null>(null); // the newest event in sight
  const listKey = JSON.stringify([ordered, back]);
  useEffect(() => {
    setTop(null);
    box.current?.scrollTo(0, 0);
  }, [listKey]);
  const waiting = top === null || sort ? 0 : events.list.filter((e) => e.id > top).length;
  const rows = waiting ? events.list.slice(waiting) : events.list;
  const keywords = rows.some((e) => e.keyword);
  const picked = params.get("event");
  const event = events.list.find((e) => String(e.id) === picked);
  const shown = services ? [] : columns.filter((c) => c.field !== "keyword" || keywords);
  const by = sort || "-time";
  const sortBy = (v: string) => set({ sort: v === "-time" ? "" : v });
  const detail = details[kind] ?? "site";
  const [near, setNear] = useState<{ at: { left: number; top: number; bottom: number }; label: string; w: string; value: string }>();
  const offer = (ev: React.MouseEvent, label: string, field: string, value?: string) => {
    if (!value) return;
    ev.preventDefault();
    setNear({ at: { left: ev.clientX, top: ev.clientY, bottom: ev.clientY }, label, w: word(field, value), value });
  };
  return (
    <div className="flex flex-col md:h-[calc(100dvh-var(--bar)-34px)]">
      <PageHead title="Log">
        <span role="status" className="flex items-center gap-1.5 text-xs text-soft">
          {to ? (
            "Custom time range"
          ) : live ? (
            <>
              <span aria-hidden className="size-2 animate-pulse rounded-full bg-[var(--az-good)]" /> Live
            </>
          ) : (
            "Paused"
          )}
          {summary.data && <span className="tabular-nums">· {summary.data.total.toLocaleString()} entries</span>}
        </span>
        {operate && part !== "changes" && (
          <Link className="az-btn az-btn--secondary" to={`/notifications?${new URLSearchParams({ log: both(part ? `part:${part}` : kind && `kind:${kind}`, search) })}`} title="Create a notification rule from this filter">
            <Bell size={16} /> Create alert
          </Link>
        )}
        <Button disabled={!!to} onClick={() => setLive(!live)}>
          {live ? <Pause size={16} /> : <Play size={16} />} {live ? "Pause" : "Follow"}
        </Button>
      </PageHead>
      <FilterBar f={filters} first={services ? serviceFields.length : 9} placeholder={services ? "Any words, such as an address or the name of a device" : "Any words, or (device:tablet or site:example.com) not port:53"}>
        <Show kind={kind} part={part} onChange={(q) => set({ ...q, search: services === !!(q.part || q.kind === "service") ? search : "", sort: "", event: "" })} />
        <Select label="Time" className="w-auto! max-md:w-full!" value={chosen || to ? "chosen" : range} onChange={(v) => (v === "chosen" ? set({ back: "", from: new Date(Date.now() - 3_600_000).toISOString(), to: new Date().toISOString() }) : set({ back: v, from: "", to: "" }))} options={[...times, { value: "chosen", label: "Custom range" }]} />
        {(chosen || to) && (
          <span className="flex flex-wrap items-center gap-1.5 text-xs text-soft">
            <Moment label="From" value={from} onChange={(v) => set({ from: v })} /> to <Moment label="Until" value={to} onChange={(v) => set({ to: v })} />
          </span>
        )}
      </FilterBar>
      {events.error && (
        <div className="mb-2.5">
          <Notice tone="bad">{events.error}</Notice>
        </div>
      )}
      <div className="flex min-h-0 flex-1 gap-3">
        <div className="flex min-w-0 flex-1 flex-col gap-3">
          <section className="az-card h-28 shrink-0 px-1 pt-1.5">
            <div className="flex justify-end px-3">
              <Legend series={series} />
            </div>
            <div className="h-[86px]">
              <TimeChart bars label="Log volume over time" series={series} from={Date.parse(summary.data?.from ?? "") || 0} step={(summary.data?.stepSeconds ?? 1) * 1000} format={(v) => v.toLocaleString()} empty={summary.isPending ? "Loading…" : "No entries."} onPick={(a, b) => set({ back: "", from: new Date(a).toISOString(), to: new Date(b).toISOString() })} />
            </div>
          </section>
          <section className="az-card relative flex min-h-0 flex-1 flex-col overflow-hidden">
            {waiting > 0 && (
              <button
                type="button"
                className="az-btn az-btn--primary absolute top-10 left-1/2 z-10 -translate-x-1/2 shadow-lg"
                onClick={() => {
                  setTop(null);
                  box.current?.scrollTo(0, 0);
                }}
              >
                {waiting} new
              </button>
            )}
            <div
              ref={box}
              className="min-h-0 flex-1 overflow-auto max-md:max-h-[70dvh]"
              onScroll={(e) => {
                const b = e.currentTarget;
                if (b.scrollTop < 8) setTop(null);
                else if (top === null) setTop(events.list[0]?.id ?? null);
                if (b.scrollHeight - b.scrollTop - b.clientHeight < 300) void events.more();
              }}
            >
              <table className="az-table log-table dense">
                <thead>
                  <tr>
                    <SortHead label="Time" field="time" by={by} down onSort={sortBy} />
                    {services && (
                      <>
                        {serviceFields.slice(0, 3).map((x) => (
                          <SortHead key={x.field} label={x.label} field={x.field} by={by} onSort={sortBy}>
                            <ColumnFilter f={filters} field={x.field} />
                          </SortHead>
                        ))}
                        <th scope="col">Message</th>
                      </>
                    )}
                    {shown.slice(0, -1).map((c) => (
                      <SortHead key={c.field} label={c.head} field={c.field} by={by} down={c.down} onSort={sortBy}>
                        {c.filter && <ColumnFilter f={filters} field={c.filter} />}
                      </SortHead>
                    ))}
                    {!services && <SortHead label="Details" field={detail === "site" ? "server" : detail} by={by} onSort={sortBy}>
                      <ColumnFilter f={filters} field={detail} />
                    </SortHead>}
                    {shown.slice(-1).map((c) => (
                      <SortHead key={c.field} label={c.head} field={c.field} by={by} onSort={sortBy}>
                        <ColumnFilter f={filters} field={c.filter!} />
                      </SortHead>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {rows.map((e) => (
                    <tr key={e.id} aria-selected={e === event} className="cursor-pointer aria-selected:bg-hover" onClick={() => !window.getSelection()?.toString() && set({ event: e === event ? "" : String(e.id) })}>
                      <td>
                        <button type="button" className="whitespace-nowrap tabular-nums" aria-label={`Details of the entry at ${new Date(e.time).toLocaleTimeString()}`}>
                          {moment(e.time)}
                        </button>
                      </td>
                      {services ? (
                        <>
                          <td>
                            <Result e={e} />
                          </td>
                          <td className="whitespace-nowrap">{e.part && parts[e.part].label}</td>
                          <td className="max-w-48 truncate font-medium text-ink" title={e.name} onContextMenu={(ev) => offer(ev, "Subject", "name", e.name)}>
                            {e.name}
                          </td>
                          <td className="w-full max-w-0 min-w-72 truncate" title={e.text}>
                            {e.text}
                          </td>
                        </>
                      ) : e.kind === "system" ? (
                        <>
                          <td>
                            <Result e={e} />
                          </td>
                          <td colSpan={shown.length} className="w-full max-w-0 min-w-72 truncate" title={e.text} onContextMenu={(ev) => offer(ev, "Subject", "name", e.name)}>
                            <span className="font-medium text-ink">{e.name ?? "Firewall"}</span> {e.text}
                          </td>
                        </>
                      ) : (
                        <>
                          {shown.slice(0, -1).map((c) => (
                            <td key={c.field} className={c.className} title={c.className?.includes("truncate") ? c.value?.(e) : undefined} onContextMenu={(ev) => offer(ev, c.head, c.filter!, c.value?.(e))}>
                              {c.cell(e)}
                            </td>
                          ))}
                          <td className="w-full max-w-0 min-w-52 truncate" title={says(e)} onContextMenu={(ev) => offer(ev, e.site ? "Website" : "Server", e.site ? "site" : "server", e.site ?? e.serverName)}>
                            {says(e)}
                          </td>
                          {shown.slice(-1).map((c) => (
                            <td key={c.field} className={c.className} onContextMenu={(ev) => offer(ev, c.head, c.filter!, c.value?.(e))}>
                              {c.cell(e)}
                            </td>
                          ))}
                        </>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
              {rows.length === 0 && (
                <p className="px-4 py-4 text-center text-sm text-soft">{events.pending ? "Loading…" : search || kind || part || back || from ? kind === "connection" ? "No connections. They only show here while reporting is on, which is a switch on the page Reports." : (hintFor(params) ? `Nothing matches yet. ${hintFor(params)}` : "Nothing matches.") : "Nothing has been logged yet. Policies only write here when their log setting is on."}</p>
              )}
            </div>
          </section>
        </div>
        {event && <Details e={event} search={search} onFilter={filter} onClose={() => set({ event: "" })} />}
      </div>
      {near && (
        <NearMenu label={`${near.label} ${near.value}`} at={near.at} onClose={() => setNear(undefined)}>
          <p className="truncate px-2 pt-1 pb-1.5 text-xs text-soft">
            {near.label}: {near.value}
          </p>
          {[
            { label: asks(search, near.w) ? "Remove this filter" : "Include", to: toggle(search, near.w) },
            { label: "Exclude", to: toggle(search, `-${near.w}`) },
            ...(search ? [{ label: "Add as OR", to: `${search} or ${near.w}` }, { label: "Filter by this only", to: near.w }] : []),
          ].map((x) => (
            <button key={x.label} type="button" className="w-full rounded-sm px-2 py-1.5 text-left text-sm hover:bg-hover focus-visible:bg-hover" onClick={() => set({ search: x.to, event: "" })}>
              {x.label}
            </button>
          ))}
        </NearMenu>
      )}
    </div>
  );
}

/** A point in time, in the time of this computer. */
function Moment({ label, value, onChange }: { label: string; value: string; onChange: (iso: string) => void }) {
  const d = new Date(value);
  const local = Number.isNaN(d.getTime()) ? "" : new Date(d.getTime() - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 19);
  return <input aria-label={label} type="datetime-local" step={1} className="field w-auto! compact" value={local} onChange={(e) => onChange(e.target.value && new Date(e.target.value).toISOString())} />;
}

/** Everything about one event. Each value can become a filter. */
function Details({ e, search, onFilter, onClose }: { e: Event; search: string; onFilter: (w: string) => void; onClose: () => void }) {
  const row = (label: string, value: string | number | undefined, field?: string, shown?: ReactNode) => {
    if (value === undefined || value === "") return null;
    const w = field && word(field, String(value));
    return (
      <div key={label} className="group grid grid-cols-[84px_minmax(0,1fr)_auto] items-start gap-2 px-4 py-1">
        <dt className="text-soft">{label}</dt>
        <dd className="break-words text-ink">{shown ?? value}</dd>
        {w && (
          <span className="flex gap-0.5">
            <button type="button" aria-label={`Only ${label.toLowerCase()} ${value}`} title="Include" aria-pressed={asks(search, w)} className="rounded-sm p-0.5 text-soft hover:text-ink aria-pressed:text-link" onClick={() => onFilter(w)}>
              <Filter size={13} aria-hidden />
            </button>
            <button type="button" aria-label={`Leave out ${label.toLowerCase()} ${value}`} title="Exclude" className="rounded-sm p-0.5 text-soft hover:text-ink aria-pressed:text-link" aria-pressed={asks(search, `-${w}`)} onClick={() => onFilter(`-${w}`)}>
              <FilterX size={13} aria-hidden />
            </button>
          </span>
        )}
      </div>
    );
  };
  const config = useDraft().data?.config;
  const { operate } = useRights();
  const [rule, setRule] = useState<Seen>();
  const seen = onFirewall && operate ? seenIn(e, config) : undefined;
  const passed = e.action === "allow" || e.action === "alert";
  const mono = (v?: string) => <span className="font-mono">{v}</span>;
  const inside = e.listed === "source" ? e.destination : e.source;
  return (
    <aside aria-label="Details" className="az-card flex w-80 shrink-0 flex-col max-md:fixed max-md:inset-x-0 max-md:bottom-0 max-md:z-40 max-md:max-h-[75dvh] max-md:w-full max-md:shadow-2xl">
      <header className="flex items-center justify-between gap-2 border-b border-line px-4 py-2">
        <span className="flex items-center gap-2 text-sm font-semibold">
          <Result e={e} /> {new Date(e.time).toLocaleString()}
        </span>
        <IconButton label="Close the details" onClick={onClose}>
          <X size={16} />
        </IconButton>
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto py-2 text-xs">
        {(e.signature ?? e.text) && <p className="px-4 pb-2 text-sm break-words text-ink">{e.signature ?? e.text}</p>}
        {seen && (
          <div className="flex flex-wrap gap-2 px-4 pb-3">
            <Button look={passed ? "danger" : "main"} onClick={() => setRule({ ...seen, action: passed ? "block" : "allow" })}>
              {passed ? <Ban size={14} /> : <Check size={14} />} {passed ? "Block" : "Allow"}
            </Button>
            <Button onClick={() => setRule({ ...seen, action: passed ? "allow" : "block" })}>
              <ShieldPlus size={14} /> Create rule
            </Button>
          </div>
        )}
        {rule && <RuleDialog seen={rule} onClose={() => setRule(undefined)} />}
        <dl>
          {row("Service", e.part, "part", e.part && parts[e.part].label)}
          {row("Subject", e.name, "name")}
          {row("Policy", e.policy ?? (e.kind === "policy" ? "none" : undefined), "policy", e.policy ?? "No matching policy")}
          {row("Limit exceeded", e.limit && { new: "new connections per minute", open: "open connections", scan: "distinct destinations per minute" }[e.limit])}
          {row("Keyword", e.keyword, "keyword")}
          {row("Device", e.device, "device", e.deviceName ? <>{e.deviceName} <span className="font-mono text-soft">{e.device}</span></> : mono(e.device))}
          {row("User", e.user, "user")}
          {row("Website", e.site, "site")}
          {row("Source", e.source, "source", mono(end(e.source, e.sourcePort)))}
          {row("Destination", e.destination, "destination", mono(e.destination))}
          {row("Port", e.destinationPort, "port")}
          {row("Protocol", e.protocol, "protocol", [e.protocol, e.application].filter(Boolean).join(", "))}
          {row("App", e.app, "app")}
          {row("Server", e.serverName, "server")}
          {row("File", e.url, "url")}
          {row("Size", e.sizeBytes, undefined, bytes(e.sizeBytes ?? 0))}
          {row("Country", e.country, "country")}
          {row("From zone", e.from, "from")}
          {row("To zone", e.to, "to")}
          {row("Ingress interface", e.in, "in", mono(e.in))}
          {row("Egress interface", e.out, "out", mono(e.out))}
          {row("List", e.list, "list", `${e.list}, which has the ${e.listed}`)}
          {row("Severity", e.severity, "severity")}
          {row("Category", e.category, "category")}
          {row("Signature", e.signatureId, "signature")}
          {row("Service", e.service, "service")}
          {row("Request", e.request)}
          {row("Reference", e.reference)}
          {row("Web filter", e.webFilter, "webfilter", e.webFilter && <Link className="text-link" to={openAt("/web-filters", "webFilters", e.webFilter)}>{e.webFilter}</Link>)}
          {row("File type", e.fileType, "filetype")}
          {row("Decryption", e.decryption, "decryption", e.decryption && results[e.decryption] + (e.decryptionReason ? `: ${e.decryptionReason}` : ""))}
        </dl>
        {!!e.findings?.length && (
          <div className="px-4 pt-2">
            <h3 className="mb-1 font-semibold">Findings</h3>
            <ul className="space-y-1">
              {e.findings.map((f, i) => (
                <li key={i} className="break-words text-ink-2">
                  {f.message} <span className="text-soft">({[f.severity, f.place, f.field].filter(Boolean).join(", ")})</span>
                </li>
              ))}
            </ul>
          </div>
        )}
        <ul className="mt-3 space-y-1.5 border-t border-line px-4 pt-3">
          {e.policy && (
            <li>
              <Link to={`/policies?${new URLSearchParams({ open: `policies:${e.policy}` })}`}>Open the policy {e.policy}</Link>
            </li>
          )}
          {inside && (
            <li>
              {e.device && <Link className="mb-1.5 block" to={`/reports?${new URLSearchParams({ search: word("device", e.device) })}`}>Report about {e.deviceName ?? e.device}</Link>}
              <Link to={`/live?${new URLSearchParams({ address: inside })}`}>Connections of {inside} now</Link>
            </li>
          )}
          {settingsOf(e).map((p) => (
            <li key={p.to}>
              <Link to={p.to}>{p.label}</Link>
            </li>
          ))}
        </ul>
      </div>
    </aside>
  );
}
