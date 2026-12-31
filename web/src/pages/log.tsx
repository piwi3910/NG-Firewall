import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ArrowRight, Ban, Bell, Check, Filter, FilterX, Pause, Play, ShieldPlus, X } from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { client, type Event, take, useDraft, useRights } from "../api";
import { colors, Legend, TimeChart } from "../charts";
import { openAt } from "../policy";
import { RuleDialog, type Seen, seenIn } from "../rule";
import { live as onFirewall } from "../scope";
import { toggle, word, words } from "../search";
import { Button, bytes, Choice, IconButton, Notice, PageHead, Tag } from "../ui";

const kinds = [
  { value: "", label: "Logged" },
  { value: "connection", label: "All connections" },
  { value: "policy", label: "Policies" },
  { value: "ips", label: "Attacks" },
  { value: "malware", label: "Malware" },
  { value: "threat", label: "Threats" },
  { value: "web", label: "Published services" },
  { value: "system", label: "Firewall" },
] as const;
type Kind = Exclude<(typeof kinds)[number]["value"], "">;

const times = [
  { value: "", label: "Any time" },
  { value: "15", label: "Last 15 minutes" },
  { value: "60", label: "Last hour" },
  { value: "360", label: "Last 6 hours" },
  { value: "1440", label: "Last 24 hours" },
  { value: "10080", label: "Last 7 days" },
  { value: "44640", label: "Last 31 days" },
];

const tones = { allow: "good", deny: "bad", reject: "bad", alert: "warn", block: "bad", continue: "plain" } as const;
const results = { decrypted: "decrypted", checked: "certificate checked", passed: "not decrypted", stopped: "stopped" };
const end = (address?: string, port?: number) => (address ? (port ? (address.includes(":") ? `[${address}]:${port}` : `${address}:${port}`) : address) : "—");

export const Result = ({ e }: { e: Event }) => (e.action ? <Tag tone={tones[e.action]}>{e.action === "continue" ? "log only" : e.action}</Tag> : <Tag>system</Tag>);

type Query = { kind?: Kind; search?: string; since?: string; until?: string };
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
        const last = old?.list[0]?.id;
        const list = await ask(last ? { after: last, limit: 1000 } : { limit: page });
        if (over) return;
        setState((s) => (last && s.key === key ? (list.length || s.error ? { key, list: [...list, ...s.list].slice(0, most), more: s.more || s.list.length + list.length > most } : s) : { key, list, more: list.length === page }));
      } catch (e) {
        if (over) return;
        setState((s) => ({ ...(s.key === key ? s : { key, list: [], more: false }), error: (e as Error).message }));
      }
      if (live) timer = setTimeout(run, 1500);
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

/** One line that says what an event is about. */
function What({ e }: { e: Event }) {
  if (e.kind === "system")
    return (
      <>
        <span className="font-medium text-ink">{e.name ?? "Firewall"}</span> {e.text}
      </>
    );
  return (
    <>
      {e.deviceName && e.direction !== "in" ? <span className="font-medium text-ink" title={e.source}>{e.deviceName}</span> : <span className="font-mono text-ink">{end(e.source, e.kind === "web" ? undefined : e.sourcePort)}</span>}
      <ArrowRight size={12} aria-label="to" className="mx-1.5 inline text-soft" />
      <span className="font-mono text-ink">{e.kind === "web" ? e.service : end(e.destination, e.destinationPort)}</span>
      {e.kind === "malware" && <span className="ml-2.5 break-all">{e.url}</span>}
      {(e.signature ?? e.serverName ?? e.list) && <span className="ml-2.5 text-ink-2">{e.signature ?? e.serverName ?? `on the list ${e.list}`}</span>}
    </>
  );
}

const facets: Record<string, string> = { action: "Result", keyword: "Keyword", device: "Device", user: "User", site: "Website", source: "Source", destination: "Destination", port: "Port", app: "App", policy: "Policy", signature: "Signature" };

export function Log() {
  const [params, setParams] = useSearchParams();
  const { operate } = useRights();
  const [live, setLive] = useState(true);
  const [search, back, from, to] = ["search", "back", "from", "to"].map((k) => params.get(k) ?? "") as [string, string, string, string];
  const kind = kinds.find((k) => k.value === params.get("kind"))?.value ?? "";
  const set = (change: Record<string, string>) =>
    setParams(
      (old) => {
        const q = new URLSearchParams(old);
        for (const [k, v] of Object.entries(change)) v ? q.set(k, v) : q.delete(k);
        return q;
      },
      { replace: true },
    );
  // What is typed searches after a moment. A click on a value counts at once.
  const [text, setText] = useState(search);
  const sent = useRef(search);
  if (sent.current !== search) {
    sent.current = search;
    if (text.trim() !== search) setText(search);
  }
  useEffect(() => {
    if (text.trim() === search) return;
    const t = setTimeout(() => {
      sent.current = text.trim();
      set({ search: text.trim(), event: "" });
    }, 300);
    return () => clearTimeout(t);
  }, [text]);
  const filter = (w: string) => set({ search: toggle(search, w) });

  const query: Query = { kind: kind || undefined, search: search || undefined, since: from || undefined, until: to || undefined };
  const events = useEvents(query, back, live && !to);
  const summary = useQuery({
    queryKey: ["event-summary", query, back],
    queryFn: () => take(client.GET("/events/summary", { params: { query: { ...query, since: back ? new Date(Date.now() - Number(back) * 60_000).toISOString() : query.since } } })),
    refetchInterval: live && !to ? 5000 : false,
    placeholderData: keepPreviousData,
  });
  const bars = summary.data?.bars ?? [];
  const series = [
    { label: "Blocked", color: colors.stopped, values: bars.map((b) => b.blocked) },
    { label: "Allowed", color: colors.receive, values: bars.map((b) => b.allowed) },
    { label: "Other", color: colors.send, values: bars.map((b) => b.other) },
  ];

  // While someone reads further down, new rows wait, so nothing moves away.
  const box = useRef<HTMLDivElement>(null);
  const [top, setTop] = useState<number | null>(null); // the newest event in sight
  const listKey = JSON.stringify([query, back]);
  useEffect(() => {
    setTop(null);
    box.current?.scrollTo(0, 0);
  }, [listKey]);
  const waiting = top === null ? 0 : events.list.filter((e) => e.id > top).length;
  const rows = waiting ? events.list.slice(waiting) : events.list;
  const keywords = rows.some((e) => e.keyword);
  const picked = params.get("event");
  const event = events.list.find((e) => String(e.id) === picked);
  const used = words(search);
  return (
    <div className="flex flex-col md:h-[calc(100dvh-var(--bar)-34px)]">
      <PageHead title="Log">
        <span role="status" className="flex items-center gap-1.5 text-xs text-soft">
          {to ? (
            "A time in the past"
          ) : live ? (
            <>
              <span aria-hidden className="size-2 animate-pulse rounded-full bg-[var(--az-good)]" /> Live
            </>
          ) : (
            "Paused"
          )}
          {summary.data && <span className="tabular-nums">· {summary.data.total.toLocaleString()} entries</span>}
        </span>
        {operate && (
          <Link className="az-btn az-btn--secondary" to={`/notifications?${new URLSearchParams({ log: [kind && `kind:${kind}`, search].filter(Boolean).join(" ") })}`} title="Make a rule that sends a message about entries like these">
            <Bell size={16} /> Tell me about these
          </Link>
        )}
        <Button disabled={!!to} onClick={() => setLive(!live)}>
          {live ? <Pause size={16} /> : <Play size={16} />} {live ? "Pause" : "Follow"}
        </Button>
      </PageHead>
      <div className="mb-2.5 flex flex-wrap items-center gap-2.5">
        <Choice label="Show" value={kind} options={[...kinds]} onChange={(v) => set({ kind: v, event: "" })} />
        <select aria-label="Time" className="field w-auto! max-md:w-full!" value={from || to ? "chosen" : back} onChange={(e) => set({ back: e.target.value, from: "", to: "" })}>
          {(from || to) && (
            <option value="chosen" hidden>
              {[from, to].filter(Boolean).map((t) => new Date(t).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" })).join(" to ")}
            </option>
          )}
          {times.map((t) => (
            <option key={t.value} value={t.value}>
              {t.label}
            </option>
          ))}
        </select>
        <input
          aria-label="Search"
          type="search"
          spellCheck={false}
          autoCapitalize="none"
          className="field min-w-56 flex-1"
          maxLength={1000}
          placeholder="Any words, or device:tablet site:example.com -port:53"
          title="Words can ask for one field: kind, action, policy, source, destination, address, port, protocol, app, in, out, interface, signature, severity, category, server, site, device, user, country, from, to, keyword, service, list or name. A minus in front leaves entries out, and a star at the end finds what begins like this."
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
      </div>
      {used.length > 0 && (
        <ul aria-label="Filters" className="mb-2.5 flex flex-wrap items-center gap-1.5">
          {used.map((w) => (
            <li key={w}>
              <button type="button" aria-label={`Remove the filter ${w}`} className="az-badge az-badge--neutral cursor-pointer gap-1.5 font-mono text-xs hover:text-ink" onClick={() => filter(w)}>
                {w} <X size={11} aria-hidden />
              </button>
            </li>
          ))}
          <li>
            <button type="button" className="px-1.5 text-xs text-link hover:underline" onClick={() => set({ search: "" })}>
              Clear
            </button>
          </li>
        </ul>
      )}
      {events.error && (
        <div className="mb-2.5">
          <Notice tone="bad">{events.error}</Notice>
        </div>
      )}
      <div className="flex min-h-0 flex-1 gap-3">
        <section aria-label="Most frequent" className={`az-card w-56 shrink-0 overflow-y-auto py-2 max-lg:hidden ${event ? "max-2xl:hidden" : ""}`}>
          {(summary.data?.top ?? [])
            .filter((t) => facets[t.field] && t.values.length > 0)
            .map((t) => (
              <div key={t.field} className="mb-2.5">
                <h2 className="px-3 py-1 text-xs font-semibold text-soft">{facets[t.field]}</h2>
                <ul>
                  {t.values.slice(0, 5).map((v) => {
                    const w = word(t.field, v.value);
                    const on = used.includes(w);
                    return (
                      <li key={v.value} className="group flex items-center hover:bg-hover">
                        <button type="button" aria-pressed={on} title={`Only ${v.label ?? v.value}`} className={`flex min-w-0 flex-1 items-center gap-2 py-[3px] pl-3 text-left text-xs ${on ? "font-semibold text-link" : "text-ink-2"}`} onClick={() => filter(w)}>
                          <span className={`min-w-0 flex-1 truncate ${v.label ? "" : "font-mono"}`}>{v.label ?? (v.value === "none" ? "no policy matched" : v.value)}</span>
                          <span className="text-soft tabular-nums">{v.count.toLocaleString()}</span>
                        </button>
                        <button type="button" aria-label={`Leave out ${v.label ?? v.value}`} title="Leave out" className="px-2 py-1 text-soft opacity-0 group-hover:opacity-100 hover:text-ink focus-visible:opacity-100" onClick={() => filter(word(t.field, v.value, true))}>
                          <FilterX size={12} aria-hidden />
                        </button>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ))}
          {summary.data?.total === 0 && <p className="px-3 py-2 text-xs text-soft">Nothing to count.</p>}
        </section>
        <div className="flex min-w-0 flex-1 flex-col gap-3">
          <section className="az-card h-28 shrink-0 px-1 pt-1.5">
            <div className="flex justify-end px-3">
              <Legend series={series} />
            </div>
            <div className="h-[86px]">
              <TimeChart bars label="Entries over time" series={series} from={Date.parse(summary.data?.from ?? "") || 0} step={(summary.data?.stepSeconds ?? 1) * 1000} format={(v) => v.toLocaleString()} empty={summary.isPending ? "Loading…" : "No entries."} onPick={(a, b) => set({ back: "", from: new Date(a).toISOString(), to: new Date(b).toISOString() })} />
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
                    {["Time", "Result", "What", "App", "Policy", ...(keywords ? ["Keyword"] : []), "Interfaces"].map((h) => (
                      <th key={h}>{h}</th>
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
                      <td>
                        <Result e={e} />
                      </td>
                      <td className="w-full max-w-0 min-w-72 truncate" title={e.text ?? e.signature}>
                        <What e={e} />
                      </td>
                      <td className="max-w-40 truncate">{e.app ?? e.application ?? e.protocol}</td>
                      <td className="max-w-44 truncate">{e.policy ?? (e.kind === "policy" || e.kind === "connection" ? <span className="text-soft">none matched</span> : "")}</td>
                      {keywords && <td className="max-w-32 truncate">{e.keyword}</td>}
                      <td className="font-mono whitespace-nowrap">{[e.in, e.out].filter(Boolean).join(" → ")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {rows.length === 0 && (
                <p className="px-4 py-12 text-center text-sm text-soft">{events.pending ? "Loading…" : search || kind || back || from ? kind === "connection" ? "No connections. They only show here while reporting is on, which is a switch on the page Reports." : "Nothing matches." : "Nothing has been logged yet. Policies only write here when their log setting is on."}</p>
              )}
            </div>
          </section>
        </div>
        {event && <Details e={event} used={used} onFilter={filter} onClose={() => set({ event: "" })} />}
      </div>
    </div>
  );
}

/** Everything about one event. Each value can become a filter. */
function Details({ e, used, onFilter, onClose }: { e: Event; used: string[]; onFilter: (w: string) => void; onClose: () => void }) {
  const row = (label: string, value: string | number | undefined, field?: string, shown?: ReactNode) => {
    if (value === undefined || value === "") return null;
    const w = field && word(field, String(value));
    return (
      <div key={label} className="group grid grid-cols-[84px_minmax(0,1fr)_auto] items-start gap-2 px-4 py-1">
        <dt className="text-soft">{label}</dt>
        <dd className="break-words text-ink">{shown ?? value}</dd>
        {w && (
          <span className="flex gap-0.5">
            <button type="button" aria-label={`Only ${label.toLowerCase()} ${value}`} title="Only these" aria-pressed={used.includes(w)} className="rounded-sm p-0.5 text-soft hover:text-ink aria-pressed:text-link" onClick={() => onFilter(w)}>
              <Filter size={13} aria-hidden />
            </button>
            <button type="button" aria-label={`Leave out ${label.toLowerCase()} ${value}`} title="Leave these out" className="rounded-sm p-0.5 text-soft hover:text-ink" onClick={() => onFilter(`-${w}`)}>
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
              <ShieldPlus size={14} /> Make a rule
            </Button>
          </div>
        )}
        {rule && <RuleDialog seen={rule} onClose={() => setRule(undefined)} />}
        <dl>
          {row("About", e.name, "name")}
          {row("Policy", e.policy ?? (e.kind === "policy" ? "none" : undefined), "policy", e.policy ?? "No policy matched")}
          {row("Over the limit", e.limit && { new: "new connections a minute", open: "open connections", scan: "different targets a minute" }[e.limit])}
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
          {row("Came in at", e.in, "in", mono(e.in))}
          {row("Left at", e.out, "out", mono(e.out))}
          {row("List", e.list, "list", `${e.list}, which has the ${e.listed}`)}
          {row("Severity", e.severity, "severity")}
          {row("Category", e.category, "category")}
          {row("Signature", e.signatureId, "signature")}
          {row("Service", e.service, "service")}
          {row("Request", e.request)}
          {row("Reference", e.reference)}
          {row("Web filter", e.webFilter, "webfilter", e.webFilter && <Link className="text-link" to={openAt("/web-filters", "webFilters", e.webFilter)}>{e.webFilter}</Link>)}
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
          {e.kind === "ips" && (
            <li>
              <Link to="/ips">Intrusion prevention</Link>
            </li>
          )}
          {e.kind === "web" && (
            <li>
              <Link to="/web-firewall">Web firewall</Link>
            </li>
          )}
          {e.kind === "malware" && (
            <li>
              <Link to="/antivirus">Malware scanning</Link>
            </li>
          )}
          {e.kind === "threat" && (
            <li>
              <Link to="/threats">Threat blocking</Link>
            </li>
          )}
        </ul>
      </div>
    </aside>
  );
}
