import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Download, ShieldPlus } from "lucide-react";
import { type ReactNode, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { client, take, useAction, useDraft, useRights } from "../api";
import { colors, Legend, Ranking, TimeChart } from "../charts";
import { Feature, turn } from "../feature";
import type { Field, Item } from "../form";
import { Select } from "../picker";
import { timeRanges } from "../policy";
import { RuleDialog, type Seen } from "../rule";
import { live as onFirewall } from "../scope";
import type { components } from "../schema";
import { FilterBar } from "../filters";
import { both, logPage, toggle, word } from "../search";
import { Button, Cell, Choice, IconButton, Notice, PageHead, Panel, SortHead, Table, Tag, bytes, when } from "../ui";
import { LoadBalancerReport } from "./loadbalancer";
import { Section } from "./system";

type Schemas = components["schemas"];
type By = Schemas["ReportField"];
type Row = Schemas["ReportRow"];
type Advice = Schemas["ReportAdvice"];

const ranges: { value: Schemas["ReportRange"]; label: string }[] = [
  { value: "hour", label: "Last hour" },
  { value: "day", label: "Last 24 hours" },
  { value: "week", label: "Last 7 days" },
  { value: "month", label: "Last month" },
  { value: "quarter", label: "Last 3 months" },
  { value: "year", label: "Last year" },
];

const titles: Record<By, string> = {
  device: "Device", user: "User", from: "From zone", to: "To zone", policy: "Policy", app: "App", category: "Kind of app", site: "Website", host: "Server", port: "Port", country: "Country",
  direction: "Direction", action: "Result", decryption: "SSL inspection", reason: "Why not inspected", service: "Service", status: "Answer", detail: "What", severity: "Severity",
};
const many: Partial<Record<By, string>> = {
  device: "Devices", user: "Users", policy: "Policies", app: "Apps", category: "Kinds of apps", site: "Websites", host: "Servers", port: "Ports", country: "Countries", service: "Services", status: "Answers",
};

type View = { value: string; label: string; kind?: Schemas["ReportKind"]; /** Words that belong to it. */ only?: string; /** The first is the table. */ by: By[]; /** Traffic does not count, only how often. */ often?: boolean; empty: string };
const views: View[] = [
  { value: "", label: "Overview", by: ["site", "app", "device", "category", "country", "policy", "user", "port"], empty: "Nothing on record at this time." },
  { value: "websites", label: "Websites", only: "-site:none", by: ["site", "category", "device", "host"], empty: "No websites on record." },
  { value: "apps", label: "Apps", by: ["app", "category", "device", "port"], empty: "No apps on record." },
  { value: "devices", label: "Devices and users", only: "-device:none", by: ["device", "user", "site", "app"], empty: "No devices on record." },
  { value: "policies", label: "Policies", by: ["policy", "from", "to", "port"], empty: "No policy decided about anything." },
  { value: "blocked", label: "Blocked", only: "action:blocked", by: ["site", "device", "port", "policy", "country"], often: true, empty: "Nothing was blocked." },
  { value: "attacks", label: "Attacks", kind: "attack", by: ["detail", "severity", "device", "country"], often: true, empty: "No alerts. Intrusion prevention has to be on in the policies." },
  { value: "threats", label: "Threats", kind: "threat", by: ["detail", "device", "country", "port"], often: true, empty: "No traffic with addresses on a list. Threat blocking has to be on." },
  { value: "inspection", label: "SSL inspection", only: "-decryption:none", by: ["site", "decryption", "reason", "device"], empty: "SSL inspection saw no connections. It has to be on in the policies." },
  { value: "published", label: "Published services", kind: "request", by: ["service", "site", "status", "country", "host"], often: true, empty: "No requests to published services." },
];

const countryNames = new Intl.DisplayNames(["en"], { type: "region" });
const results: Record<string, string> = { allow: "Allowed", blocked: "Blocked", decrypted: "Inspected", passed: "Not inspected", stopped: "Stopped" };

function nameOf(by: By, key: string, label?: string) {
  if (key === "") return by === "policy" ? "No policy matched" : by === "reason" ? "Inspected" : by === "user" ? "Nobody signed in" : "Not known";
  if (key === "*") return "Many small ones";
  if (label) return label;
  if (by === "country" && /^[A-Z]{2}$/.test(key)) return countryNames.of(key) ?? key;
  return results[key] ?? key;
}

const useReport = (query: { range: Schemas["ReportRange"]; kind?: Schemas["ReportKind"]; by: By[]; search?: string; limit?: number; sort?: string }) =>
  useQuery({ queryKey: ["reports", query], queryFn: () => take(client.GET("/reports/traffic", { params: { query } })), refetchInterval: 30_000, placeholderData: keepPreviousData });

function save(name: string, rows: Row[], by: By) {
  // A program for tables would run a value that begins like a formula.
  const cell = (v: string | number) => `"${String(v).replaceAll('"', '""').replace(/^(?=[=+\-@\t\r])/, "'")}"`;
  const lines = [[titles[by], "Name", "Times", "Blocked", "Sent bytes", "Received bytes", "Devices", "First seen", "Last seen"], ...rows.map((r) => [r.key, nameOf(by, r.key, r.label), r.count, r.blocked, r.sentBytes, r.receivedBytes, r.devices, r.first, r.last])];
  const url = URL.createObjectURL(new Blob([lines.map((l) => l.map(cell).join(",")).join("\r\n")], { type: "text/csv" }));
  Object.assign(document.createElement("a"), { href: url, download: `${name}.csv` }).click();
  URL.revokeObjectURL(url);
}

/** What a row says for a rule. */
const ruleFields: Partial<Record<By, (r: Row) => Seen>> = {
  site: (r) => ({ site: r.key }), app: (r) => ({ app: r.key, appName: r.label }), category: (r) => ({ app: r.key, appName: r.label }),
  device: (r) => ({ device: r.key, deviceName: r.label }), port: (r) => ({ port: r.key }), user: (r) => ({ user: r.key }),
};

function Part({ title, more, children, className = "" }: { title: string; more?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`az-card flex min-w-0 flex-col ${className}`}>
      <header className="flex min-h-10 flex-wrap items-center justify-between gap-x-3 border-b border-line px-4 py-1.5">
        <h2 className="text-sm font-semibold">{title}</h2>
        {more}
      </header>
      <div className="min-h-0 flex-1">{children}</div>
    </section>
  );
}

export function Reports() {
  const draft = useDraft();
  const { operate } = useRights();
  const [params, setParams] = useSearchParams();
  const [rule, setRule] = useState<Seen>();
  const get = (k: string) => params.get(k) ?? "";
  const set = (change: Record<string, string>) =>
    setParams((old) => {
      const q = new URLSearchParams(old);
      for (const [k, v] of Object.entries(change)) v ? q.set(k, v) : q.delete(k);
      return q;
    });
  const range = ranges.find((r) => r.value === get("range"))?.value ?? "day";
  const search = get("search");
  const extra = ["advice", "settings", "load-balancer"].includes(get("view")) ? get("view") : "";
  const view = views.find((v) => v.value === get("view")) ?? views[0]!;
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const on = !!config.reporting?.enabled;
  const toggleReports = (
    <Feature
      title="Keep records for reports"
      part="reporting"
      value={on ? "on" : "off"}
      modes={[
        { value: "off", label: "Off", about: "Only what policies log is known. Records from before stay until they are too old." },
        { value: "on", label: "On", about: "Counts every connection by website, app, device, user, country and policy, and shows all connections in the log." },
      ]}
      onChange={(c, v) => turn(c, "reporting", v === "on")}
    >
      <p className="text-sm text-soft">Everything stays on this firewall. Only totals are kept, not each connection, and never what is on a page. Tell the people on your network that you do this.</p>
    </Feature>
  );
  if (!onFirewall)
    return (
      <>
        <PageHead title="Reports" about="Websites, apps and devices on your network. Each firewall keeps its own records." />
        {toggleReports}
        <ReportSettings />
      </>
    );
  return (
    <>
      <PageHead title="Reports">
        <Select label="Time" className="w-auto!" value={range} onChange={(v) => set({ range: v })} options={ranges} />
      </PageHead>
      <div className="mb-3">
        <Choice label="Report" value={extra || view.value} options={[...views.map(({ value, label }) => ({ value, label })), { value: "load-balancer", label: "Load balancer" }, { value: "advice", label: "Suggestions" }, { value: "settings", label: "Settings" }]} onChange={(v) => set({ view: v, sort: "" })} />
      </div>
      {((!on && extra !== "load-balancer") || extra === "settings") && toggleReports}
      {extra === "settings" ? (
        <ReportSettings />
      ) : extra === "load-balancer" ? (
        <LoadBalancerReport range={range === "quarter" || range === "year" ? "month" : range} shorter={range === "quarter" || range === "year"} />
      ) : extra === "advice" ? (
        <Suggestions range={range} onRule={operate ? setRule : undefined} />
      ) : (
        <>
          <FilterBar
            f={{
              fields: (view.kind ? others[view.kind]! : connectionFields).map((by) => ({ field: by, label: titles[by], show: (v) => nameOf(by, v === "none" ? "" : v), hint: by === "port" ? "Such as tcp 443" : undefined })),
              search,
              onChange: (v) => set({ search: v }),
              about: ["reports", range, view.value],
              load: async (field, rest) => {
                const r = await take(client.GET("/reports/traffic", { params: { query: { range, kind: view.kind, by: [field as By], search: both(view.only, rest) || undefined, sort: "-count", limit: 200 } } }));
                return (r.lists[0]?.rows ?? []).filter((x) => x.key !== "*").map((x) => ({ value: x.key || "none", label: nameOf(field as By, x.key, x.label), count: x.count }));
              },
            }}
            first={9}
            placeholder="Any words, or (device:tablet or category:video) not app:netflix"
          />
          <Shown key={view.value} view={view} range={range} search={search} onFilter={(w) => set({ search: toggle(search, w) })} onView={(v) => set({ view: v, sort: "" })} sort={get("sort")} onSort={(v) => set({ sort: v })} onRule={operate ? setRule : undefined} />
        </>
      )}
      {rule && <RuleDialog seen={rule} onClose={() => setRule(undefined)} />}
    </>
  );
}

/** What one can filter by, the most useful first. */
const connectionFields: By[] = ["device", "site", "app", "category", "policy", "port", "action", "country", "user", "host", "from", "to", "direction", "decryption", "reason"];
const others: Partial<Record<Schemas["ReportKind"], By[]>> = {
  attack: ["detail", "severity", "device", "country", "action", "policy", "port", "user", "from", "to"],
  threat: ["detail", "device", "country", "port", "action", "user", "from", "to"],
  request: ["service", "site", "status", "country", "host", "action", "user"],
};

type ShownProps = { view: View; range: Schemas["ReportRange"]; search: string; onFilter: (w: string) => void; onView: (v: string) => void; sort: string; onSort: (by: string) => void; onRule?: (s: Seen) => void };

function Shown({ view, range, search, onFilter, onView, sort, onSort, onRule }: ShownProps) {
  const [limit, setLimit] = useState(50);
  const [often, setOften] = useState(!!view.often);
  const by = sort || (often ? "-count" : "-traffic");
  const report = useReport({ range, kind: view.kind, by: view.by, search: both(view.only, search) || undefined, limit, sort: by });
  const d = report.data;
  if (!d) return report.error ? <Notice tone="bad">{report.error.message}</Notice> : <p className="text-soft">Loading…</p>;
  const from = Date.parse(d.from);
  const step = d.stepSeconds * 1000;
  const counted = (n: number) => n.toLocaleString();
  const series = often
    ? [
        { label: "Blocked", color: colors.stopped, values: d.bars.map((b) => b.blocked) },
        { label: view.kind ? "Let through" : "Allowed", color: colors.receive, values: d.bars.map((b) => b.count - b.blocked) },
      ]
    : [
        { label: "Received", color: colors.receive, values: d.bars.map((b) => b.receivedBytes) },
        { label: "Sent", color: colors.send, values: d.bars.map((b) => b.sentBytes) },
      ];
  const noun = view.kind === "request" ? "requests" : view.kind === "attack" ? "alerts" : "connections";
  const size = (r: { count: number; sentBytes: number; receivedBytes: number }) => (often ? r.count : r.sentBytes + r.receivedBytes);
  const sorted = (rows: Row[]) => [...rows].sort((a, b) => size(b) - size(a) || b.count - a.count);
  const wordOf = (by: By, r: Row) => word(by, r.key || "none");
  const ruleFor = (by: By, r: Row): Seen | undefined => {
    const make = r.key && r.key !== "*" && !view.kind ? ruleFields[by] : undefined;
    // The rule is about what the filters say too.
    return make && { ...make(r), search: both(both(view.only, search), wordOf(by, r)), action: r.blocked === r.count ? "allow" : "block" };
  };
  const ranking = (by: By) => {
    const l = d.lists.find((x) => x.by === by);
    return (
      <Ranking
        empty={by === "host" ? "Single servers are only kept for a week." : "Nothing known."}
        rows={sorted(l?.rows ?? []).slice(0, 8).map((r) => ({
          key: r.key,
          label: nameOf(by, r.key, r.label),
          value: size(r),
          text: often ? counted(r.count) : bytes(size(r)),
          title: `${nameOf(by, r.key, r.label)}: ${counted(r.count)} ${noun}, ${bytes(r.receivedBytes)} received, ${bytes(r.sentBytes)} sent`,
          hint: "Shows only this",
          to: r.key === "*" ? undefined : () => onFilter(wordOf(by, r)),
        }))}
      />
    );
  };
  const main = view.by[0]!;
  const head = (label: string, field: string, down = false) => <SortHead label={label} field={field} by={by} down={down} onSort={onSort} />;
  const list = d.lists.find((l) => l.by === main);
  const page: Partial<Record<By, string>> = { site: "websites", app: "apps", device: "devices", policy: "policies" };
  const back = { hour: "60", day: "1440", week: "10080", month: "44640", quarter: "", year: "" }[range];
  return (
    <div className={`space-y-3 transition-opacity ${report.isPlaceholderData ? "opacity-60" : ""}`}>
      {report.error && <Notice tone="bad">{report.error.message}</Notice>}
      {d.enabled && d.since && Date.parse(d.since) > from + step && <p className="text-xs text-soft">Records begin {when(d.since)}.</p>}
      <Part
        title={`${counted(d.total.count)} ${noun}${d.total.blocked ? `, ${counted(d.total.blocked)} blocked` : ""}${view.kind === "attack" || view.kind === "threat" ? "" : `, ${bytes(d.total.receivedBytes)} received, ${bytes(d.total.sentBytes)} sent`}`}
        className="h-52"
        more={
          <span className="flex flex-wrap items-center gap-3">
            <Legend series={series} />
            <Choice label="Count" value={often ? "often" : "size"} options={[{ value: "size", label: "Traffic" }, { value: "often", label: "Number" }]} onChange={(v) => setOften(v === "often")} />
          </span>
        }
      >
        <TimeChart bars label={view.label} series={series} from={from} step={step} format={often ? counted : bytes} empty={d.enabled || d.since ? view.empty : "Turn on reporting above and commit. The first records show after a minute."} />
      </Part>
      {view.value === "" ? (
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {view.by.map((by) => (
            <Part
              key={by}
              title={many[by] ?? titles[by]}
              more={
                page[by] && (
                  <button type="button" className="text-xs text-link hover:underline" onClick={() => onView(page[by]!)}>
                    All {(d.lists.find((l) => l.by === by)?.total ?? 0).toLocaleString()}
                  </button>
                )
              }
            >
              {ranking(by)}
            </Part>
          ))}
        </div>
      ) : (
        <div className="grid items-start gap-3 xl:grid-cols-[minmax(0,1fr)_300px]">
          <Part
            title={many[main] ?? view.label}
            more={
              !!list?.rows.length && (
                <Button look="quiet" onClick={() => save(`${view.value}-${range}`, list.rows, main)}>
                  <Download size={14} /> Save as CSV
                </Button>
              )
            }
          >
            <Table filtered head={[
                head(titles[main], "name"),
                ...(often ? [] : [head("Received", "received", true), head("Sent", "sent", true), head("Traffic", "traffic", true)]),
                head(noun[0]!.toUpperCase() + noun.slice(1), "count", true),
                head("Blocked", "blocked", true),
                ...(main === "device" || view.kind === "request" ? [] : [head("Devices", "devices", true)]),
                head("First seen", "first", true),
                head("Last seen", "last", true),
                "",
              ]} empty={view.empty}>
              {(list?.rows ?? []).map((r) => {
                const seen = onRule && ruleFor(main, r);
                const name = nameOf(main, r.key, r.label);
                return (
                  <tr key={r.key}>
                    <Cell className="max-w-72">
                      {r.key === "*" ? name : (
                        <button type="button" className="block max-w-full truncate text-left font-medium hover:underline" title={`Only ${name}`} onClick={() => onFilter(wordOf(main, r))}>
                          {name}
                        </button>
                      )}
                      {r.label && r.label !== r.key && main === "device" && <span className="block font-mono text-xs text-soft">{r.key}</span>}
                    </Cell>
                    {!often && (
                      <>
                        <Cell className="whitespace-nowrap tabular-nums">{bytes(r.receivedBytes)}</Cell>
                        <Cell className="whitespace-nowrap tabular-nums">{bytes(r.sentBytes)}</Cell>
                        <Cell className="whitespace-nowrap tabular-nums">{bytes(size(r))}</Cell>
                      </>
                    )}
                    <Cell className="tabular-nums">{counted(r.count)}</Cell>
                    <Cell className="tabular-nums">{r.blocked ? <span className="text-bad">{counted(r.blocked)}</span> : ""}</Cell>
                    {main !== "device" && view.kind !== "request" && <Cell className="tabular-nums">{r.devices || ""}</Cell>}
                    <Cell className="whitespace-nowrap text-xs">{when(r.first)}</Cell>
                    <Cell className="whitespace-nowrap text-xs">{when(r.last)}</Cell>
                    <Cell className="w-0 whitespace-nowrap">
                      {seen && (
                        <IconButton label={`Make a rule for ${name}`} onClick={() => onRule(seen)}>
                          <ShieldPlus size={16} />
                        </IconButton>
                      )}
                    </Cell>
                  </tr>
                );
              })}
            </Table>
            <p className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-line px-4 py-2 text-xs text-soft">
              {list && list.total > list.rows.length && (
                <button type="button" className="text-link hover:underline" onClick={() => setLimit(Math.min(1000, limit * 4))}>
                  Show more of {counted(list.total)}
                </button>
              )}
              {!view.kind && main !== "policy" && <Link to={`${logPage(search, back)}&kind=connection`}>See the connections in the log</Link>}
            </p>
          </Part>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-1">
            {view.by.slice(1).map((by) => (
              <Part key={by} title={by === "host" && view.kind === "request" ? "Visitors" : (many[by] ?? titles[by])}>
                {ranking(by)}
              </Part>
            ))}
          </div>
        </div>
      )}
      <p className="text-xs text-soft">
        Countries: <a className="text-link" href="https://db-ip.com" target="_blank" rel="noreferrer">IP Geolocation by DB-IP</a>
      </p>
    </div>
  );
}

const tones = { high: "bad", medium: "warn", low: "plain" } as const;
const weights = { high: "Important", medium: "Look at it", low: "Good to know" };

function Suggestions({ range, onRule }: { range: Schemas["ReportRange"]; onRule?: (s: Seen) => void }) {
  const advice = useQuery({ queryKey: ["reports", "advice", range], queryFn: () => take(client.GET("/reports/advice", { params: { query: { range } } })), refetchInterval: 60_000, placeholderData: keepPreviousData });
  const act = (a: Advice) => {
    const { action, apply: _, ...r } = a.rule!;
    onRule?.({ ...r, action, search: a.search });
  };
  return (
    <Panel title="Suggestions from your traffic and policies">
      {advice.error && <Notice tone="bad">{advice.error.message}</Notice>}
      {advice.data?.length ? (
        <ul className="divide-y divide-line">
          {advice.data.map((a, i) => (
            <li key={i} className="flex flex-wrap items-center gap-x-5 gap-y-2 px-4 py-3">
              <div className="min-w-64 flex-1">
                <p className="flex flex-wrap items-center gap-2 text-sm font-medium">
                  {a.title} <Tag tone={tones[a.importance]}>{weights[a.importance]}</Tag>
                </p>
                <p className="mt-0.5 max-w-4xl text-sm text-soft">{a.text}</p>
              </div>
              <div className="flex flex-wrap gap-2">
                {a.search && (
                  <Link className="az-btn az-btn--secondary" to={`/reports?${new URLSearchParams({ view: "devices", range, search: a.search })}`}>
                    Show traffic
                  </Link>
                )}
                {a.policy && (
                  <Link className="az-btn az-btn--secondary" to={`/policies?${new URLSearchParams({ open: `policies:${a.policy}` })}`}>
                    Open the policy
                  </Link>
                )}
                {a.rule && onRule && (
                  <Button look="main" onClick={() => act(a)}>
                    {a.rule.action === "block" ? "Block…" : "Allow…"}
                  </Button>
                )}
              </div>
            </li>
          ))}
        </ul>
      ) : (
        <p className="px-4 py-10 text-center text-sm text-soft">{advice.isPending ? "Loading…" : "Nothing stands out. Policies count as unused after a week of records, so choose a longer time to see those."}</p>
      )}
    </Panel>
  );
}

const timed = (i: Item) => Boolean((i.during as string[] | undefined)?.length);
const settings: Field[] = [
  { key: "keepDays", label: "Days to keep", type: "number", placeholder: "90", help: "Older records are deleted. The size on disk stays limited" },
  { key: "noSites", label: "Do not remember websites and servers", type: "check", help: "Apps, devices and policies still show. The log leaves out the names too" },
  { key: "email", label: "Send by email with", type: "choice", none: "Do not send", options: (c) => (c.alerts ?? []).filter((a) => ["email", "microsoft365", "google"].includes(a.type)).map((a) => ({ value: a.name })), help: "A channel for email, from the page Notifications. The report goes to its recipients" },
  { key: "every", label: "How often", type: "choice", none: "Every week, on Monday", options: () => [{ value: "day", label: "Every day" }, { value: "month", label: "Every month, on the first" }], show: (i) => !!i.email && !timed(i) },
  { key: "every", label: "It covers", type: "choice", none: "The last week", options: () => [{ value: "day", label: "The last day" }, { value: "month", label: "The last month" }], show: (i) => !!i.email && timed(i) },
  { key: "during", label: "Or when a time range begins", type: "list", only: true, options: timeRanges, any: "None", show: (i) => !!i.email, help: "Such as every first Monday. The report goes out each time it begins" },
];

export function ReportSettings() {
  const draft = useDraft();
  const { operate } = useRights();
  const test = useAction(() => take(client.POST("/tools/report-test")));
  if (!draft.data) return null;
  const { config } = draft.data;
  return (
    <div className="space-y-3">
      <Section part={{ key: "reporting", title: "Settings", fields: settings }} config={config} />
      {onFirewall && config.reporting?.email && (
        <div className="flex flex-wrap items-center gap-3">
          <Button disabled={!operate || test.isPending} onClick={() => test.mutate(undefined)}>
            Send the report now
          </Button>
          {test.error && <Notice tone="bad">{test.error.message}</Notice>}
          {test.isSuccess && <span role="status" className="text-sm text-good">Sent.</span>}
        </div>
      )}
    </div>
  );
}
