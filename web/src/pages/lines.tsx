import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { client, take, useAction, useDraft, useEdit, useRights } from "../api";
import { colors, Legend, TimeChart } from "../charts";
import { CollectionPage } from "../collection";
import type { Field } from "../form";
import { timeRanges } from "../policy";
import type { components } from "../schema";
import { live as onFirewall } from "../scope";
import { Button, Cell, Choice, duration, Notice, Panel, Table, Tag, when } from "../ui";
import { disabledField, names } from "./collections";

type Test = components["schemas"]["SpeedTest"];

const speed = (v?: number) => (v ? `${v >= 100 ? Math.round(v) : v} Mbit/s` : "—");
const wait = (v?: number) => (v === undefined ? "—" : `${v >= 10 ? Math.round(v) : v} ms`);

const fields: Field[] = [
  { key: "interface", label: "Internet connection", type: "choice", options: names("interfaces") },
  { key: "downloadMbit", label: "Promised download speed (Mbit/s)", type: "number", help: "What the provider promises. Without it, nobody is told when the line is slow" },
  { key: "uploadMbit", label: "Promised upload speed (Mbit/s)", type: "number" },
  {
    key: "test", label: "Test the speed", type: "choice",
    options: () => [
      { value: "daily", label: "Once a day" },
      { value: "six-hourly", label: "Every 6 hours" },
      { value: "hourly", label: "Every hour" },
      { value: "never", label: "Only when somebody asks" },
    ],
    help: "A test fills the line for about 20 seconds. On 1 Gbit/s it moves about 1 GB, so test a mobile connection rarely",
  },
  { key: "time", label: "First test of the day", placeholder: "04:30", help: "Empty means a time in the night", show: (i) => i.test !== "never" && !(i.during as string[] | undefined)?.length },
  { key: "during", label: "Or test in time ranges", type: "list", only: true, options: timeRanges, any: "None", show: (i) => i.test !== "never" && !i.time, help: "When one begins, and then as often as chosen while it lasts" },
  { key: "alertBelowPercent", label: "Slow below (percent of the promise)", type: "number", placeholder: "70", more: true, help: "Two tests in a row must be slower" },
  { key: "server", label: "Own LibreSpeed server", placeholder: "https://speed.example.com", more: true, help: "Empty means Cloudflare" },
  { key: "ping", label: "Address to ask for the delay", placeholder: "9.9.9.9", more: true, help: "Asked every 10 seconds. Empty means 9.9.9.9, and 1.1.1.1 when that one does not answer" },
  disabledField,
];

const hour = 3600_000;
const ranges = { day: { label: "Day", step: hour, count: 24 }, month: { label: "Month", step: 24 * hour, count: 31 }, year: { label: "Year", step: 7 * 24 * hour, count: 53 } };

/** The mean of the tests in each step of a range. */
function graph(tests: Test[], range: keyof typeof ranges) {
  const { step, count } = ranges[range];
  const end = new Date();
  if (range === "day") end.setMinutes(60, 0, 0);
  else end.setHours(24, 0, 0, 0);
  const from = end.getTime() - count * step;
  const of = (pick: (t: Test) => number | undefined) => {
    const all: number[][] = Array.from({ length: count }, () => []);
    for (const t of tests) {
      const v = t.error ? undefined : pick(t);
      if (v !== undefined) all[Math.floor((Date.parse(t.time) - from) / step)]?.push(v);
    }
    return all.map((l) => (l.length ? l.reduce((a, b) => a + b, 0) / l.length : -1));
  };
  return { from, step, of };
}

function Progress({ onDone }: { onDone: () => void }) {
  const now = useQuery({ queryKey: ["speed-test"], queryFn: () => take(client.GET("/status/speed-test")), refetchInterval: (q) => (q.state.data?.running ? 500 : 3000) });
  const running = now.data?.running ?? false;
  useEffect(() => {
    if (!running) onDone();
  }, [running, onDone]);
  if (!running) return null;
  const words = { delay: "Measuring the delay", download: "Receiving", upload: "Sending" };
  return (
    <Panel title={`Testing ${now.data?.interface}`} className="mt-6">
      <div className="flex items-baseline gap-4 p-5" role="status">
        <span className="text-sm text-soft">{now.data?.step ? words[now.data.step] : "Starting"}…</span>
        {now.data?.mbit !== undefined && <strong className="text-2xl font-semibold tabular-nums">{speed(now.data.mbit)}</strong>}
      </div>
    </Panel>
  );
}

function Results({ line, tests }: { line: string; tests: Test[] }) {
  const [range, setRange] = useState<keyof typeof ranges>("month");
  const { operate } = useRights();
  const draft = useDraft();
  const edit = useEdit();
  const last = tests.find((t) => !t.error);
  const { from, step, of } = graph(tests, range);
  const speeds = [{ label: "Download", color: colors.receive, values: of((t) => t.downloadMbit) }, { label: "Upload", color: colors.send, values: of((t) => t.uploadMbit) }];
  const delays = [
    { label: "Line idle", color: colors.stopped, values: of((t) => t.milliseconds) },
    { label: "While receiving", color: colors.receive, values: of((t) => t.downloadMilliseconds) },
    { label: "While sending", color: colors.send, values: of((t) => t.uploadMilliseconds) },
  ];
  const full = Math.max(last?.downloadMilliseconds ?? 0, last?.uploadMilliseconds ?? 0);
  const shaped = draft.data?.config.shaping?.some((s) => s.interface === line);
  const limit = (v: number) => Math.max(1, Math.floor(v * 0.95));
  const shape = () =>
    edit.mutate((c) => void (c.shaping = [...(c.shaping ?? []), { interface: line, downloadMbit: limit(last!.downloadMbit), uploadMbit: limit(last!.uploadMbit) }]));
  return (
    <>
      {last && !shaped && !last.shaped && full > last.milliseconds + 30 && (
        <div className="mt-6">
          <Notice tone="warn">
            <span className="flex flex-wrap items-center justify-between gap-3">
              <span>
                The delay of {line} rises from {wait(last.milliseconds)} to {wait(full)} while the line is full. Calls and games suffer from that. Traffic shaping at 95 percent of the measured speed avoids it, but
                needs more processor power.
              </span>
              <Button disabled={!operate || edit.isPending} onClick={shape}>
                Add traffic shaping to the draft
              </Button>
            </span>
          </Notice>
          {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        </div>
      )}
      <div className="mt-6 flex justify-end">
        <Choice label="Time" value={range} options={Object.entries(ranges).map(([value, r]) => ({ value: value as keyof typeof ranges, label: r.label }))} onChange={setRange} />
      </div>
      <div className="mt-3 grid gap-6 lg:grid-cols-2">
        {[
          { title: `Speed of ${line}`, series: speeds, format: (v: number) => (v < 10 ? `${+v.toFixed(1)} Mbit/s` : `${Math.round(v)} Mbit/s`) },
          { title: `Delay of ${line}`, series: delays, format: (v: number) => `${v < 10 ? +v.toFixed(1) : Math.round(v)} ms` },
        ].map((g) => (
          <Panel key={g.title} title={g.title}>
            <div className="px-5 pt-3">
              <Legend series={g.series} />
            </div>
            <div className="h-56 p-3">
              <TimeChart label={g.title} series={g.series} from={from} step={step} format={g.format} empty="No test in this time." />
            </div>
          </Panel>
        ))}
      </div>
    </>
  );
}

const limits = (
  <CollectionPage
    part
    name="shaping"
    noun="connection"
    keyField="interface"
    title="Short delays on a full line"
    about="The firewall holds the line just below its real speed, so calls and games stay smooth while somebody downloads. Priorities in policies need this."
    empty="No connection is held below its speed."
    fresh={() => ({ interface: "" })}
    columns={[
      { head: "Interface", cell: (i) => <span className="font-mono">{String(i.interface)}</span> },
      { head: "Download", cell: (i) => (i.downloadMbit ? `${i.downloadMbit} Mbit/s` : "—") },
      { head: "Upload", cell: (i) => (i.uploadMbit ? `${i.uploadMbit} Mbit/s` : "—") },
    ]}
    fields={[
      { key: "interface", label: "Internet connection", type: "choice", options: names("interfaces"), help: "It does not use the fast path then, so a fast line needs more processor power" },
      { key: "downloadMbit", label: "Download speed (Mbit/s)", type: "number", help: "Use 90 to 95 percent of what the line reaches" },
      { key: "uploadMbit", label: "Upload speed (Mbit/s)", type: "number", help: "Use 90 to 95 percent of what the line reaches" },
      { key: "overhead", label: "Extra bytes per packet", type: "number", placeholder: "44", help: "What the line adds to each packet. 44 is safe for all common lines" },
      disabledField,
    ]}
  />
);

export function InternetLines() {
  const { operate } = useRights();
  const cache = useQueryClient();
  const status = useQuery({ queryKey: ["internet-lines"], queryFn: () => take(client.GET("/status/internet-lines")), refetchInterval: 10_000, enabled: onFirewall });
  const start = useAction((name: string) => take(client.POST("/tools/speed-test", { body: { interface: name } })));
  const [chosen, choose] = useState("");
  const [done] = useState(() => () => void cache.invalidateQueries({ queryKey: ["internet-lines"] }));
  const lines = status.data?.lines ?? [];
  const tests = status.data?.tests ?? [];
  const known = [...new Set([...lines.map((l) => l.interface), ...tests.map((t) => t.interface)])];
  const line = known.includes(chosen) ? chosen : (known[0] ?? "");
  const own = tests.filter((t) => t.interface === line);
  const outages = (status.data?.outages ?? []).filter((o) => o.interface === line);
  const of = (i: unknown) => lines.find((l) => l.interface === i);
  return (
    <CollectionPage
      name="internetLines"
      noun="line"
      keyField="interface"
      title="Internet lines"
      about="Speed test, delay and outages of your internet connections, with their history. Shows whether you get what the provider promised."
      empty="No line is measured yet. Add your internet connection."
      fresh={() => ({ interface: "", test: "daily" })}
      columns={[
        { head: "Interface", cell: (i) => <span className="font-mono">{String(i.interface)}</span> },
        {
          head: "State", live: true,
          cell: (i) => {
            const l = of(i.interface);
            return l?.measured ? <Tag tone={l.up ? "good" : "bad"}>{l.up ? "works" : "no internet"}</Tag> : <Tag>not measured</Tag>;
          },
        },
        { head: "Delay", live: true, cell: (i) => wait(of(i.interface)?.milliseconds) },
        { head: "Lost packets", live: true, cell: (i) => (of(i.interface)?.lossPercent === undefined ? "—" : `${of(i.interface)!.lossPercent} %`) },
        {
          head: "Last 30 days", live: true,
          cell: (i) => {
            const l = of(i.interface);
            return l?.availablePercent === undefined ? "—" : `${l.availablePercent} %, ${l.outages} ${l.outages === 1 ? "outage" : "outages"}`;
          },
        },
        { head: "Promised", cell: (i) => (i.downloadMbit || i.uploadMbit ? `${i.downloadMbit ?? "?"} / ${i.uploadMbit ?? "?"} Mbit/s` : "—") },
        { head: "Next test", live: true, cell: (i) => (of(i.interface)?.nextTest ? when(of(i.interface)!.nextTest!) : "—") },
        {
          head: "Test", live: true,
          cell: (i) => (
            <Button
              className="whitespace-nowrap" disabled={!operate || start.isPending}
              onClick={() => {
                choose(String(i.interface));
                start.mutate(String(i.interface), { onSuccess: () => void cache.invalidateQueries({ queryKey: ["speed-test"] }) });
              }}
            >
              Test now
            </Button>
          ),
        },
      ]}
      fields={fields}
    >
      {limits}
      {onFirewall && (
        <>
          {(start.error ?? status.error) && (
            <div className="mt-4">
              <Notice tone="bad">{(start.error ?? status.error)!.message}</Notice>
            </div>
          )}
          <Progress onDone={done} />
          {known.length > 1 && (
            <div className="mt-6">
              <Choice label="Line" value={line} options={known.map((value) => ({ value, label: value }))} onChange={choose} />
            </div>
          )}
          {line && (
            <>
              <Results line={line} tests={own} />
              <Panel title={`Tests of ${line}`} className="mt-6">
                <Table sorts head={["Time", "Download", "Upload", "Delay", "While full", "Server", "Notes"]} empty="No test yet.">
                  {own.slice(0, 100).map((t) => (
                    <tr key={t.time}>
                      <Cell sort={t.time}>{when(t.time)}</Cell>
                      <Cell sort={t.downloadMbit}>{speed(t.downloadMbit)}</Cell>
                      <Cell sort={t.uploadMbit}>{speed(t.uploadMbit)}</Cell>
                      <Cell sort={t.milliseconds}>{t.milliseconds ? wait(t.milliseconds) : "—"}</Cell>
                      <Cell>{t.downloadMilliseconds === undefined && t.uploadMilliseconds === undefined ? "—" : `${wait(t.downloadMilliseconds)} / ${wait(t.uploadMilliseconds)}`}</Cell>
                      <Cell>{t.server}</Cell>
                      <Cell>
                        <span className="flex flex-wrap gap-1">
                          {t.shaped && <Tag>traffic shaping on</Tag>}
                          {t.busy && <Tag tone="warn">line was in use</Tag>}
                        </span>
                        {t.error && <p className="max-w-md text-xs break-words text-bad">{t.error}</p>}
                      </Cell>
                    </tr>
                  ))}
                </Table>
              </Panel>
              <Panel title={`Outages of ${line}`} className="mt-6">
                <Table sorts head={["From", "Until", "How long"]} empty="No outage since measuring began.">
                  {outages.map((o) => (
                    <tr key={o.start}>
                      <Cell sort={o.start}>{when(o.start)}</Cell>
                      <Cell sort={o.end}>{o.end ? when(o.end) : <Tag tone="bad">lasts</Tag>}</Cell>
                      <Cell sort={(o.end ? Date.parse(o.end) : Date.now()) - Date.parse(o.start)}>{duration(((o.end ? Date.parse(o.end) : Date.now()) - Date.parse(o.start)) / 1000)}</Cell>
                    </tr>
                  ))}
                </Table>
              </Panel>
            </>
          )}
        </>
      )}
    </CollectionPage>
  );
}
