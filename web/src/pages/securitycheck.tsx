import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { client, take, useAction, useDraft, useEdit, useRights, useWholeDraft } from "../api";
import { CollectionPage } from "../collection";
import { Editor, type Field } from "../form";
import { Select } from "../picker";
import { openAt } from "../policy";
import { RuleDialog, type Seen } from "../rule";
import type { components } from "../schema";
import { live as onFirewall, scope } from "../scope";
import { Button, Cell, Choice, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { Tile } from "../card";
import { texts } from "../texts/securitycheck";
import { ranges } from "./reports";

type Schemas = components["schemas"];
export type Finding = Schemas["SecurityFinding"];

const tones = { high: "bad", medium: "warn", low: "plain" } as const;
const weights = { high: "High", medium: "Medium", low: "Info" };
const areas = { access: "Access", traffic: "Traffic", protection: "Threat protection", upkeep: "Maintenance" };
const results = { passed: { tone: "good", label: "passed" }, failed: { tone: "warn", label: "to do" }, accepted: { tone: "plain", label: "accepted" } } as const;

/** Where a part of the configuration is set, and whether its entries can be opened. */
const pages: Record<string, [page: string, entries?: boolean]> = {
  policies: ["/policies", true], ruleSets: ["/rule-sets", true], zones: ["/zones", true], addresses: ["/addresses", true], services: ["/services", true], serverPools: ["/server-pools", true], reverseProxies: ["/reverse-proxy", true], timeRanges: ["/time-ranges", true],
  users: ["/users", true], signIn: ["/sign-in"], radius: ["/radius"], system: ["/system"], telemetry: ["/telemetry"], ips: ["/ips"], threatBlocking: ["/threats"], blockAttackers: ["/blocked"], dns: ["/dns"], dnsFilter: ["/dns-filtering"],
  routing: ["/routing"], updates: ["/updates"], alerts: ["/notifications"], backups: ["/backups"],
};

export function placeOf(path: string[] = []) {
  const [page, entries] = pages[path[0] ?? ""] ?? [];
  if (!page) return undefined;
  return entries && path[1] ? openAt(page, path[0]!, path[1]) : page;
}

/** Looks again whenever the draft changes. */
export function useSecurityCheck(draft: boolean) {
  const revision = useWholeDraft().data?.revision;
  return useQuery({ queryKey: ["security-check", draft && revision], queryFn: () => take(client.GET("/status/security-check", { params: { query: { draft } } })), refetchInterval: 60_000, placeholderData: keepPreviousData, enabled: onFirewall });
}

const acceptFields: Field[] = [
  { key: "finding", label: "Finding", placeholder: "unused/old-camera", help: texts.finding },
  { key: "reason", label: "Justification", help: texts.reason, placeholder: "Only used in the holidays" },
];

function Findings({ title, list, empty, inDraft, changed, onAccept }: { title: string; list: Finding[]; empty: string; changed: boolean; inDraft: boolean; onAccept: (f: Finding) => void }) {
  const cache = useQueryClient();
  const { operate } = useRights();
  const fix = useAction(async (finding: string) => {
    const d = await take(client.POST("/config/draft/advice", { body: { finding } }));
    cache.setQueryData(["draft"], d);
  });
  return (
    <Panel title={title} className="mb-4">
      {fix.error && <Notice tone="bad">{fix.error.message}</Notice>}
      {list.length ? (
        <ul className="divide-y divide-line">
          {list.map((f) => {
            const place = placeOf(f.path);
            return (
              <li key={f.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-1.5">
                <div className="min-w-64 flex-1">
                  <p className="flex flex-wrap items-center gap-2 text-sm font-medium">
                    {f.title} <Tag tone={tones[f.importance]}>{weights[f.importance]}</Tag>
                    {f.new && changed && <Tag tone="warn">new in the draft</Tag>}
                  </p>
                  <p className="text-sm text-soft">{f.text}</p>
                </div>
                <div className="flex flex-wrap gap-2">
                  {operate && (
                    <Button look="quiet" aria-label={`Accept: ${f.title}`} onClick={() => onAccept(f)}>
                      Accept risk…
                    </Button>
                  )}
                  {place && (
                    <Link className="az-btn az-btn--secondary" to={place} state={{ back: { to: "/security-check", label: "Security posture" } }} aria-label={`Open: ${f.title}`}>
                      Open
                    </Link>
                  )}
                  {operate && f.fix && inDraft && (
                    <Button look="main" disabled={fix.isPending} onClick={() => fix.mutate(f.id)}>
                      {f.fix}
                    </Button>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      ) : (
        <p className="px-4 py-3 text-center text-sm text-soft">{empty}</p>
      )}
    </Panel>
  );
}

/** What the recorded traffic says about the policies. */
function FromTraffic() {
  const on = useDraft().data?.config.reporting?.enabled;
  const { operate } = useRights();
  const [params, setParams] = useSearchParams();
  const range = ranges.find((r) => r.value === params.get("range"))?.value ?? "week";
  const [rule, setRule] = useState<Seen>();
  const advice = useQuery({ queryKey: ["reports", "advice", range], queryFn: () => take(client.GET("/reports/advice", { params: { query: { range } } })), refetchInterval: 60_000, placeholderData: keepPreviousData, enabled: !!on });
  return (
    <Panel
      title="Traffic recommendations"
      about={texts.trafficRecommendations}
      className="mb-4"
      actions={on && <Select label="Time" className="w-auto!" value={range} onChange={(v) => setParams((q) => (q.set("range", v), q), { replace: true })} options={ranges} />}
    >
      {advice.error && <Notice tone="bad">{advice.error.message}</Notice>}
      {on && advice.data?.length ? (
        <ul className="divide-y divide-line">
          {advice.data.map((a, i) => (
            <li key={i} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-1.5">
              <div className="min-w-64 flex-1">
                <p className="flex flex-wrap items-center gap-2 text-sm font-medium">
                  {a.title} <Tag tone={tones[a.importance]}>{weights[a.importance]}</Tag>
                </p>
                <p className="text-sm text-soft">{a.text}</p>
              </div>
              <div className="flex flex-wrap gap-2">
                {a.search && (
                  <Link className="az-btn az-btn--secondary" to={`/reports?${new URLSearchParams({ view: "devices", range, search: a.search })}`}>
                    Show traffic
                  </Link>
                )}
                {a.policy && (
                  <Link className="az-btn az-btn--secondary" to={openAt("/policies", "policies", a.policy)} state={{ back: { to: "/security-check", label: "Security posture" } }}>
                    Open the policy
                  </Link>
                )}
                {a.rule && operate && (
                  <Button
                    look="main"
                    onClick={() => {
                      const { action, apply: _, ...r } = a.rule!;
                      setRule({ ...r, action, search: a.search });
                    }}
                  >
                    {a.rule.action === "block" ? "Block…" : "Allow…"}
                  </Button>
                )}
              </div>
            </li>
          ))}
        </ul>
      ) : (
        <p className="px-4 py-3 text-center text-sm text-soft">
          {!on ? <>These need <Link className="text-link" to="/reports?view=settings">traffic reporting</Link>, which is off.</> : advice.isPending ? "Loading…" : "Nothing stands out. Policies count as unused after a week of records, so choose a longer time to see those."}
        </p>
      )}
      {rule && <RuleDialog seen={rule} onClose={() => setRule(undefined)} />}
    </Panel>
  );
}

const word = (score: number) => (score >= 90 ? "excellent" : score >= 75 ? "good" : score >= 60 ? "fair" : "poor");

function Live() {
  const draft = useDraft().data;
  const edit = useEdit();
  const changed = !!draft?.changes.length;
  const [which, setWhich] = useState<"draft" | "running">("draft");
  const inDraft = !changed || which === "draft";
  const check = useSecurityCheck(inDraft);
  const [accept, setAccept] = useState<Finding | null>(null);
  const r = check.data;
  if (!r || !draft) return check.error ? <Notice tone="bad">{check.error.message}</Notice> : <p className="text-soft">Loading…</p>;
  const open = r.findings.filter((f) => !f.accepted);
  const security = open.filter((f) => f.kind === "security");
  const passed = r.checks.filter((c) => c.state === "passed").length;
  const number = (i: Finding["importance"]) => security.filter((f) => f.importance === i).length;
  return (
    <div className={check.isPlaceholderData ? "opacity-60" : ""}>
      {check.error && <Notice tone="bad">{check.error.message}</Notice>}
      {changed && (
        <div className="mb-3 flex flex-wrap items-center gap-3">
          <Choice
            label="Configuration"
            value={which}
            onChange={setWhich}
            options={[
              { value: "draft", label: "Candidate (draft)" },
              { value: "running", label: "Running" },
            ]}
          />
          <p className="text-sm text-soft">{inDraft ? "This includes changes that are not committed yet." : "This is without your draft. Choose the draft to make changes."}</p>
        </div>
      )}
      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Tile label="Score" value={`${r.score}`} about={`of 100, ${word(r.score)}`} />
        <Tile label="High" value={`${number("high")}`} about="to do first" />
        <Tile label="Medium" value={`${number("medium")}`} about={`and ${number("low")} good to know`} />
        <Tile label="Passed checks" value={`${passed}`} about={`of ${r.checks.length}`} />
      </div>
      <Findings title="Recommendations" list={security} inDraft={inDraft} changed={changed} onAccept={setAccept} empty="Nothing to do. Every check that applies here passed." />
      <Findings
        title="Policy recommendations"
        list={open.filter((f) => f.kind === "policy")}
        inDraft={inDraft}
        changed={changed}
        onAccept={setAccept}
        empty={r.policiesSince ? `Nothing to do. The use of policies is on record since ${when(r.policiesSince)}, and one counts as unused after 30 days.` : "Nothing to do. The use of policies is not on record yet."}
      />
      <FromTraffic />
      <Panel title="All checks" className="mb-4">
        <Table head={["Check", "About", "Weight", "Result"]} empty="No check applies.">
          {r.checks.map((c) => (
            <tr key={c.name}>
              <Cell>{c.title}</Cell>
              <Cell className="whitespace-nowrap">{areas[c.area]}</Cell>
              <Cell className="whitespace-nowrap">{weights[c.importance]}</Cell>
              <Cell>
                <Tag tone={results[c.state].tone}>{results[c.state].label}</Tag>
              </Cell>
            </tr>
          ))}
        </Table>
      </Panel>
      {accept && (
        <Editor
          title={`Accept: ${accept.title}`}
          fields={[acceptFields[1]!]}
          initial={{}}
          config={draft.config}
          onClose={() => setAccept(null)}
          onSave={(item) =>
            edit.mutateAsync((c) => {
              const s = (c.securityCheck ??= {});
              s.accepted = [...(s.accepted ?? []).filter((a) => a.finding !== accept.id), { finding: accept.id, ...(item.reason ? { reason: String(item.reason) } : {}) }];
            })
          }
        >
          <p className="text-sm text-soft">It stays as it is and no longer lowers the score. You can take this back in the list Accepted.</p>
        </Editor>
      )}
    </div>
  );
}

export function SecurityCheck() {
  return (
    <>
      <PageHead title="Security posture" about={texts.securityPosture} />
      {scope.kind !== "shared" && <Live />}
      <CollectionPage
        part
        name="securityCheck.accepted"
        keyField="finding"
        title="Accepted risks"
        about={texts.acceptedRisks}
        noun="accepted risk"
        columns={[
          { head: "Finding", cell: (i) => <span className="font-mono">{String(i.finding)}</span> },
          { head: "Why", cell: (i) => String(i.reason ?? "") },
        ]}
        fields={acceptFields}
        fresh={() => ({ finding: "" })}
        empty="Nothing is accepted."
      />
    </>
  );
}
