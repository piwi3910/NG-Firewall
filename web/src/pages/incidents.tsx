import { useQuery } from "@tanstack/react-query";
import { Sparkles, Undo2 } from "lucide-react";
import { useContext, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { client, type Config, take, useAction, useDraft, useRights } from "../api";
import { Discussing } from "../asking";
import { GoBack } from "../commit";
import { Feature, turn } from "../feature";
import type { Field } from "../form";
import { Help } from "../help";
import type { components } from "../schema";
import { live as onFirewall, scope } from "../scope";
import { texts } from "../texts/incidents";
import { Button, Cell, Choice, Dialog, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { Section } from "./system";

type Incident = components["schemas"]["Incident"];
type Verdict = components["schemas"]["IncidentVerdict"];

const settings: Field[] = [
  { key: "sensitivity", label: "Sensitivity", type: "choice", none: "Normal", options: () => [{ value: "low", label: "Low" }, { value: "high", label: "High" }], help: texts.sensitivity },
  { key: "analysis", label: "Root cause analysis", type: "choice", none: "On request", options: () => [{ value: "automatic", label: "Automatic" }], help: texts.analysis },
];

export const severities = { info: "plain", warning: "warn", critical: "bad" } as const;
const categories: Record<Incident["category"], string> = { internet: "Internet", network: "Network", service: "Service", hardware: "Hardware", load: "Load", security: "Security", configuration: "Configuration" };
const decisions: Record<Incident["decision"], string> = { ignore: "Ignored", show: "Listed", alert: "Alerted" };
const sources: Record<Incident["signals"][number]["source"], string> = { event: "Event", metric: "Metric", log: "Log", forecast: "Forecast" };

export const useIncidents = () => useQuery({ queryKey: ["incidents"], queryFn: () => take(client.GET("/status/incidents")), refetchInterval: 5000, enabled: onFirewall });

const State = ({ of }: { of: Incident }) => <Tag tone={of.state === "open" ? severities[of.severity] : "good"}>{of.state === "open" ? of.severity : "resolved"}</Tag>;

function Detail({ incident: i, config, onBack, onClose }: { incident: Incident; config: Config; onBack: (version: number) => void; onClose: () => void }) {
  const { manage, operate } = useRights();
  const discuss = useContext(Discussing);
  const talk = (id: string) => {
    onClose();
    discuss?.(id);
  };
  const analyze = useAction(() => take(client.POST("/status/incidents/{id}/analysis", { params: { path: { id: i.id } } })));
  const judge = useAction((verdict: Verdict) => take(client.PUT("/status/incidents/{id}/verdict", { params: { path: { id: i.id } }, body: { verdict } })));
  const error = analyze.error ?? judge.error;
  const c = i.commit;
  return (
    <Dialog side title={i.title} onClose={onClose}>
      <div className="space-y-4">
        {error && <Notice tone="bad">{error.message}</Notice>}
        <div className="flex flex-wrap items-center gap-2">
          <State of={i} />
          <Tag>{categories[i.category]}</Tag>
          <span className="text-sm text-soft">
            {when(i.started)}
            {i.ended && ` to ${when(i.ended)}`}
          </span>
        </div>
        <div>
          <h3 className="flex items-center gap-1.5 text-sm font-medium text-ink-2">Probable cause <Help title="Probable cause" about={texts.cause} /></h3>
          <p className="break-words">{i.cause}</p>
        </div>
        {c && (
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-md border border-line-strong p-3">
            <div className="min-w-0 flex-1 basis-60">
              <h3 className="flex items-center gap-1.5 font-medium">Commit {c.version} {c.related && <Tag tone="warn">related</Tag>} <Help title="Commit" about={texts.commit} /></h3>
              <p className="text-sm break-words text-soft">{c.user}, {when(c.time)}{c.comment && `: ${c.comment}`}</p>
            </div>
            {operate && c.previous > 0 && <Button onClick={() => onBack(c.previous)}><Undo2 size={15} aria-hidden /> Roll back</Button>}
          </div>
        )}
        {i.affected.length > 0 && (
          <div>
            <h3 className="text-sm font-medium text-ink-2">Affected</h3>
            <p className="break-words">{i.affected.join(", ")}</p>
          </div>
        )}
        <div className="flex flex-wrap gap-2">
          {manage && discuss && (i.conversation ? (
            <Button look="main" onClick={() => talk(i.conversation!)}><Sparkles size={15} aria-hidden /> Open analysis</Button>
          ) : config.assistant?.enabled ? (
            <Button look="main" disabled={analyze.isPending} onClick={() => analyze.mutate(undefined, { onSuccess: (a) => talk(a.info.id) })}><Sparkles size={15} aria-hidden /> Analyze</Button>
          ) : (
            <Link to="/assistant" className="self-center text-sm text-link">Set up the assistant for root cause analysis</Link>
          ))}
          {operate && <Button aria-pressed={i.verdict === "real"} disabled={judge.isPending || i.verdict === "real"} onClick={() => judge.mutate("real")}>{i.verdict === "real" ? "Confirmed" : "Confirm"}</Button>}
          {operate && <Button aria-pressed={i.verdict === "false-alarm"} disabled={judge.isPending || i.verdict === "false-alarm"} onClick={() => judge.mutate("false-alarm")}>{i.verdict === "false-alarm" ? "Marked as false alarm" : "False alarm"}</Button>}
        </div>
        {i.category === "security" && <Link to={threatsOf(i)} className="text-sm text-link">Threats at that time</Link>}
        <div>
          <h3 className="mb-1 flex items-center gap-1.5 text-sm font-medium text-ink-2">Signals <Help title="Signals" about={texts.signals} /></h3>
          <ul className="divide-y divide-line rounded-md border border-line">
            {i.signals.map((s, n) => (
              <li key={n} className="px-3 py-2">
                <div className="flex flex-wrap items-center gap-2 text-xs text-soft">
                  <Tag tone={s.active ? severities[s.severity] : "plain"}>{s.active ? "active" : "over"}</Tag>
                  <span>{sources[s.source]}</span>
                  <span>{when(s.time)}</span>
                  {s.count > 1 && <span>{s.count}×, last {when(s.last)}</span>}
                </div>
                <p className="mt-1 text-sm font-medium break-words">{s.subject}</p>
                <p className="text-sm break-words">{s.text}</p>
              </li>
            ))}
          </ul>
        </div>
        <p className="flex items-center gap-1.5 text-sm text-soft">
          <span>{decisions[i.decision]}: {i.reasons.join(". ")}</span> <Help title="Decision" about={texts.decision} />
        </p>
      </div>
    </Dialog>
  );
}

/** The live feed from ten minutes before an incident. While it is open, new threats show too. */
function threatsOf(i: Incident) {
  const q = new URLSearchParams({ since: new Date(Date.parse(i.started) - 600_000).toISOString() });
  if (i.ended) q.set("until", new Date(Date.parse(i.ended) + 60_000).toISOString());
  return `/threat-center?${q}`;
}

type Filter = "alert" | "show" | "all";

function Feed({ config }: { config: Config }) {
  const s = useIncidents();
  const [params, setParams] = useSearchParams();
  const [filter, setFilter] = useState<Filter>("show");
  const [back, setBack] = useState<number | null>(null);
  const open = (id?: string) => setParams(id ? { id } : {}, { replace: !id });
  if (s.error && !s.data) return <Notice tone="bad">{s.error.message}</Notice>;
  if (!s.data?.enabled) return null;
  const { incidents, measurements, learned, patterns } = s.data;
  const shown = incidents.filter((i) => filter === "all" || i.decision === "alert" || (filter === "show" && i.decision === "show"));
  const chosen = incidents.find((i) => i.id === params.get("id"));
  return (
    <>
      {s.error && <Notice tone="bad">{s.error.message}</Notice>}
      <Panel
        title="Incidents, last 30 days"
        about={texts.feed}
        className="mb-4"
        actions={<Choice label="Filter" value={filter} onChange={setFilter} options={[{ value: "alert", label: "Alerted" }, { value: "show", label: "Relevant" }, { value: "all", label: "All" }]} />}
      >
        <Table sorts head={["State", "Incident", "Probable cause", "Affected", "Started", "Duration", ""]} empty={incidents.length ? "No incidents with this filter." : "No incidents."}>
          {shown.map((i) => (
            <tr key={i.id} className={i.state === "resolved" ? "opacity-70" : ""}>
              <Cell className="w-0"><State of={i} /></Cell>
              <Cell>
                <p className="max-w-md font-medium break-words">{i.title}</p>
                <p className="text-xs text-soft">{categories[i.category]}{i.verdict === "false-alarm" ? ", false alarm" : i.verdict === "real" ? ", confirmed" : ""}</p>
              </Cell>
              <Cell><p className="max-w-md break-words">{i.cause}</p></Cell>
              <Cell sort={i.affected.length}><span title={i.affected.join(", ")}>{i.affected.length || "—"}</span></Cell>
              <Cell sort={i.started} className="whitespace-nowrap">{when(i.started)}</Cell>
              <Cell sort={lasted(i)} className="whitespace-nowrap">{i.state === "open" ? "ongoing" : minutes(lasted(i))}</Cell>
              <Cell className="w-0 py-1"><Button onClick={() => open(i.id)}>Details</Button></Cell>
            </tr>
          ))}
        </Table>
        <p className="border-t border-line px-4 py-2 text-xs text-soft">
          {learned} of {measurements} measurements have a baseline, {patterns} log patterns are known.
        </p>
      </Panel>
      {chosen && <Detail incident={chosen} config={config} onBack={(v) => { open(); setBack(v); }} onClose={() => open()} />}
      {back !== null && <GoBack version={back} onClose={() => setBack(null)} />}
    </>
  );
}

const lasted = (i: Incident) => (Date.parse(i.ended ?? i.last) - Date.parse(i.started)) / 60000;
const minutes = (n: number) => (n < 1 ? "< 1 min" : n < 120 ? `${Math.round(n)} min` : `${Math.round(n / 60)} h`);

export function Incidents() {
  const draft = useDraft();
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const on = config.incidents?.enabled;
  return (
    <>
      <PageHead title="Incidents" about={texts.incidents} />
      <Feature
        title="Incident detection"
        part="incidents"
        value={on ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: texts.off },
          { value: "on", label: "On", about: texts.on },
        ]}
        onChange={(c, v) => turn(c, "incidents", v === "on")}
      />
      {scope.kind !== "shared" && <Feed config={config} />}
      <Section part={{ key: "incidents", title: "Settings", fields: settings }} config={config} />
    </>
  );
}
