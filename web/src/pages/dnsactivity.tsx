import { keepPreviousData, useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Check, FilterX, Pause, Play } from "lucide-react";
import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { client, type Config, take, useDraft, useEdit, useRights } from "../api";
import { Part, type Range, ranges, storedRange, storeRange, Tile } from "../card";
import { colors, Legend, Ranking, Spark, TimeChart } from "../charts";
import type { components } from "../schema";
import { scope } from "../scope";
import { Button, Cell, Choice, IconButton, Notice, PageHead, Panel, Table, Tag } from "../ui";
import { categories, categoryName, FilterNotice, FilterState, useFilter } from "./dnsfilter";

type Schemas = components["schemas"];
type DnsRange = Schemas["DnsRange"];
type Question = Schemas["DnsQuestion"];

const spans = ranges.filter((r) => r.value !== "month") as { value: DnsRange; label: string }[];
/** Nexora remembers a week at most. */
export const dnsRange = (r: Range): DnsRange => (r === "month" ? "week" : r);

export const useDnsActivity = (range: DnsRange, on = true) =>
  useQuery({ queryKey: ["dns-activity", range], queryFn: () => take(client.GET("/status/dns-filter/activity", { params: { query: { range } } })), refetchInterval: 15_000, placeholderData: keepPreviousData, enabled: on, retry: false });

const whole = (v: number) => Math.round(v).toLocaleString();
const share = (part: number, all: number) => (all > 0 ? `${((100 * part) / all).toFixed(part && part / all < 0.1 ? 1 : 0)}%` : "—");
/** The mean of what was measured, each step by how much was asked in it. */
const mean = (values: number[], by: number[]) => {
  let sum = 0;
  let all = 0;
  values.forEach((v, i) => {
    if (v < 0) return;
    sum += v * (by[i] ?? 0);
    all += by[i] ?? 0;
  });
  return all ? sum / all : -1;
};

const results: { value: Schemas["DnsResult"]; label: string; tone: "good" | "bad" | "warn" | "plain" }[] = [
  { value: "answered", label: "answered", tone: "good" },
  { value: "blocked", label: "blocked", tone: "bad" },
  { value: "changed", label: "other answer", tone: "plain" },
  { value: "failed", label: "no answer", tone: "warn" },
];

/** Puts a name on the list of names that are never blocked, or on the list of blocked ones. */
function useVerdict() {
  const edit = useEdit();
  const draft = useDraft().data?.config.dnsFilter;
  return {
    error: edit.error,
    busy: edit.isPending,
    allowed: (name: string) => Boolean(draft?.allow?.some((a) => name === a || name.endsWith(`.${a}`))),
    allow: (name: string) =>
      edit.mutate((c) => {
        const d = (c.dnsFilter ??= {} as NonNullable<Config["dnsFilter"]>);
        d.allow = [...new Set([...(d.allow ?? []), name])];
      }),
  };
}

const time = (iso: string) => {
  const d = new Date(iso);
  const clock = { hour: "2-digit", minute: "2-digit", second: "2-digit" } as const;
  return d.toDateString() === new Date().toDateString() ? d.toLocaleTimeString(undefined, clock) : d.toLocaleString(undefined, { month: "short", day: "numeric", ...clock });
};

/** Why a question got the answer it got. */
function Why({ q }: { q: Question }) {
  const by = [q.category && categoryName(q.category), q.by && q.by !== q.category && q.by].filter(Boolean).join(", ");
  return (
    <>
      {by && <p className="break-words">{by}</p>}
      {q.rule && q.rule !== q.name && <p className="font-mono text-xs break-all text-soft">{q.rule}</p>}
      {q.group && <p className="text-xs text-soft">Group {q.group}</p>}
      {!by && q.result === "answered" && <span className="text-soft">{q.cached ? "from memory" : q.server ? `asked ${q.server}` : ""}</span>}
      {!by && q.result === "failed" && <span className="text-soft">{q.code}</span>}
    </>
  );
}

function Questions({ on }: { on: boolean }) {
  const [query, setQuery] = useSearchParams();
  const [live, setLive] = useState(true);
  const { operate } = useRights();
  const verdict = useVerdict();
  const get = (k: string) => query.get(k) ?? "";
  const set = (k: string, v: string) => setQuery((q) => (v ? q.set(k, v) : q.delete(k), q), { replace: true });
  const asked = { name: get("name") || undefined, device: get("device") || undefined, result: (get("result") || undefined) as Schemas["DnsResult"] | undefined, category: get("category") || undefined };
  const filtered = Object.values(asked).some(Boolean);
  const log = useInfiniteQuery({
    queryKey: ["dns-questions", asked],
    queryFn: ({ pageParam }) => take(client.GET("/status/dns-filter/questions", { params: { query: { ...asked, range: "week", limit: 100, after: pageParam } } })),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next,
    placeholderData: keepPreviousData,
    // Older pages would move while somebody reads them.
    refetchInterval: (q) => (live && (q.state.data?.pages.length ?? 1) < 2 ? 3000 : false),
    enabled: on,
    retry: false,
  });
  const rows = log.data?.pages.flatMap((p) => p.questions) ?? [];
  return (
    <Panel title="Questions">
      <div className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-2.5">
        <input aria-label="Part of a name" type="search" className="field max-w-60 py-1.5!" placeholder="Part of a name" value={get("name")} onChange={(e) => set("name", e.target.value.trim())} />
        <input aria-label="Address of a device" type="search" className="field max-w-52 py-1.5! font-mono" placeholder="Address of a device" value={get("device")} onChange={(e) => set("device", e.target.value.trim())} />
        <select aria-label="Category" className="field max-w-52 py-1.5!" value={get("category")} onChange={(e) => set("category", e.target.value)}>
          <option value="">Any category</option>
          {Object.entries(categories).map(([k, c]) => (
            <option key={k} value={k}>
              {c.label}
            </option>
          ))}
        </select>
        <Choice label="Result" value={get("result")} options={[{ value: "", label: "All" }, ...results.map((r) => ({ value: r.value as string, label: r.label }))]} onChange={(v) => set("result", v)} />
        <span className="ml-auto flex gap-1">
          {filtered && (
            <IconButton label="Show all questions" onClick={() => setQuery((q) => (["name", "device", "category", "result"].forEach((k) => q.delete(k)), q), { replace: true })}>
              <FilterX size={16} />
            </IconButton>
          )}
          <IconButton label={live ? "Stop following" : "Follow new questions"} onClick={() => setLive(!live)}>
            {live ? <Pause size={16} /> : <Play size={16} />}
          </IconButton>
        </span>
      </div>
      {(log.error ?? verdict.error) && <Notice tone="bad">{(log.error ?? verdict.error)!.message}</Notice>}
      <Table filtered head={["Time", "Device", "Name", "Result", "Why", ""]} empty={!on ? "The questions show here while the filter runs." : log.isPending ? "Loading…" : filtered ? "Nothing matches." : "No device asked for a name yet."}>
        {rows.map((q, i) => (
          <tr key={`${q.time} ${q.device} ${q.name} ${q.type} ${i}`}>
            <Cell className="text-xs whitespace-nowrap tabular-nums">{time(q.time)}</Cell>
            <Cell>
              <button type="button" className="text-left hover:underline" title={`Only ${q.deviceName ?? q.device}`} onClick={() => set("device", q.device)}>
                {q.deviceName ?? <span className="font-mono">{q.device}</span>}
              </button>
              {q.deviceName && <p className="font-mono text-xs text-soft">{q.device}</p>}
            </Cell>
            <Cell>
              <span className="font-mono text-sm break-all">{q.name}</span> <span className="text-xs text-soft">{q.type}</span>
            </Cell>
            <Cell>
              <Tag tone={results.find((r) => r.value === q.result)?.tone}>{results.find((r) => r.value === q.result)?.label ?? q.result}</Tag>
            </Cell>
            <Cell className="text-sm">
              <Why q={q} />
            </Cell>
            <Cell className="w-0 py-1">
              {operate && q.result === "blocked" && (
                <Button look="quiet" className="py-1.5! whitespace-nowrap" disabled={verdict.busy || verdict.allowed(q.name)} onClick={() => verdict.allow(q.name)}>
                  <Check size={15} /> {verdict.allowed(q.name) ? "Allowed in the draft" : "Never block"}
                </Button>
              )}
            </Cell>
          </tr>
        ))}
      </Table>
      {log.hasNextPage && (
        <div className="border-t border-line p-3 text-center">
          <Button disabled={log.isFetchingNextPage} onClick={() => void log.fetchNextPage()}>
            Older questions
          </Button>
        </div>
      )}
    </Panel>
  );
}

/** What the devices asked for. */
export function DnsActivity() {
  const [range, setRange] = useState<DnsRange>(() => dnsRange(storedRange()));
  const [, setQuery] = useSearchParams();
  const on = Boolean(useFilter().data?.screens);
  const a = useDnsActivity(range, on);
  const d = a.data;
  const from = Date.parse(d?.from ?? "") || 0;
  const step = (d?.stepSeconds ?? 60) * 1000;
  const allowed = d?.questions.map((n, i) => Math.max(0, n - (d.blocked[i] ?? 0))) ?? [];
  const cached = d ? mean(d.cached, d.questions) : -1;
  const half = d ? mean(d.milliseconds, d.questions) : -1;
  const show = (k: string, v: string) => {
    setQuery(new URLSearchParams({ [k]: v }), { replace: true });
    document.getElementById("questions")?.scrollIntoView({ behavior: "smooth" });
  };
  const list = (l: Schemas["Counted"][] | undefined, key: string, hint: string, label = (c: Schemas["Counted"]) => c.name ?? c.key) =>
    (l ?? []).slice(0, 8).map((c) => ({ key: c.key, label: label(c), title: c.name ? c.key : undefined, value: c.count, text: c.count.toLocaleString(), hint, to: () => show(key, c.key) }));
  const empty = !on ? "The filter is not running." : a.isPending ? "Loading…" : "Nothing in this time.";
  const series = [
    { label: "Answered", color: colors.plain, values: allowed },
    { label: "Blocked", color: colors.stopped, values: d?.blocked ?? [] },
  ];
  return (
    <>
      <PageHead title="DNS activity" about="The names that devices on your network ask for, and what the filter did about them.">
        <FilterState />
        <Choice
          label="Time"
          value={range}
          options={spans}
          onChange={(v) => {
            setRange(v);
            storeRange(v);
          }}
        />
      </PageHead>
      <div className="mb-4 space-y-2 empty:hidden">
        <FilterNotice off="The firewall answers names without keeping track of them. The filter counts them, also when it blocks nothing." />
        {on && a.error && <Notice tone="bad">{a.error.message}</Notice>}
      </div>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <Tile label="Questions" value={d ? whole(d.totalQuestions) : "—"}>
          <Spark values={d?.questions ?? []} />
        </Tile>
        <Tile label="Blocked" value={d ? whole(d.totalBlocked) : "—"} about={d && share(d.totalBlocked, d.totalQuestions)}>
          <Spark values={d?.blocked ?? []} color={colors.stopped} />
        </Tile>
        <Tile label="Answered from memory" value={cached < 0 ? "—" : `${Math.round(cached * 100)}%`}>
          <Spark values={(d?.cached ?? []).map((v) => Math.max(0, v))} top={1} />
        </Tile>
        <Tile label="Time for an answer" value={half < 0 ? "—" : `${half < 10 ? half.toFixed(1) : Math.round(half)} ms`} about="for half of them">
          <Spark values={(d?.milliseconds ?? []).map((v) => Math.max(0, v))} />
        </Tile>
      </div>
      <Part title="Questions over time" className="mt-3" more={<Legend series={series} />}>
        <div className="h-52">
          <TimeChart label="Questions over time" bars series={series} from={from} step={step} format={whole} empty={empty} />
        </div>
      </Part>
      <div className="mt-3 grid gap-3 md:grid-cols-2 2xl:grid-cols-4">
        <Part title="Blocked most">
          <Ranking rows={list(d?.blockedNames, "name", "Show its questions")} empty={empty} />
        </Part>
        <Part title="Why it was blocked">
          <Ranking rows={list(d?.categories, "category", "Show its questions", (c) => categoryName(c.key))} empty={empty} />
        </Part>
        <Part title="Devices that ask most">
          <Ranking rows={list(d?.devices, "device", "Show its questions")} empty={empty} />
        </Part>
        <Part title="Asked for most">
          <Ranking rows={list(d?.names, "name", "Show its questions")} empty={empty} />
        </Part>
      </div>
      <div id="questions" className="mt-3 scroll-mt-16">
        <Questions on={on} />
      </div>
      <p className="mt-3 text-sm text-soft">
        The last 50,000 questions are kept in memory, not on a drive.
        {scope.kind === "own" && (
          <>
            {" "}
            To block a name for a zone or a person, use a <Link to="/web-filters">web filter</Link>.
          </>
        )}
      </p>
    </>
  );
}
