import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { client, take, useAction, useDraft, useEdit, useRights, useWholeDraft } from "../api";
import { CollectionPage } from "../collection";
import { Editor, type Field } from "../form";
import { openAt } from "../policy";
import type { components } from "../schema";
import { live as onFirewall, scope } from "../scope";
import { Button, Cell, Choice, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { Tile } from "../card";

type Schemas = components["schemas"];
export type Finding = Schemas["SecurityFinding"];

const tones = { high: "bad", medium: "warn", low: "plain" } as const;
const weights = { high: "Important", medium: "Look at it", low: "Good to know" };
const areas = { access: "Who gets in", traffic: "What passes", protection: "Protection", upkeep: "Upkeep" };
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
  { key: "finding", label: "Finding", placeholder: "unused/old-camera", help: "As the list above names it" },
  { key: "reason", label: "Why it is fine", placeholder: "Only used in the holidays" },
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
              <li key={f.id} className="flex flex-wrap items-center gap-x-5 gap-y-2 px-4 py-3">
                <div className="min-w-64 flex-1">
                  <p className="flex flex-wrap items-center gap-2 text-sm font-medium">
                    {f.title} <Tag tone={tones[f.importance]}>{weights[f.importance]}</Tag>
                    {f.new && changed && <Tag tone="warn">new in the draft</Tag>}
                  </p>
                  <p className="mt-0.5 max-w-4xl text-sm text-soft">{f.text}</p>
                </div>
                <div className="flex flex-wrap gap-2">
                  {operate && (
                    <Button look="quiet" aria-label={`Accept: ${f.title}`} onClick={() => onAccept(f)}>
                      Accept…
                    </Button>
                  )}
                  {place && (
                    <Link className="az-btn az-btn--secondary" to={place} state={{ back: { to: "/security-check", label: "Security check" } }} aria-label={`Open: ${f.title}`}>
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
        <p className="px-4 py-8 text-center text-sm text-soft">{empty}</p>
      )}
    </Panel>
  );
}

const word = (score: number) => (score >= 90 ? "very good" : score >= 75 ? "good" : score >= 60 ? "can be better" : "needs work");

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
            label="What to check"
            value={which}
            onChange={setWhich}
            options={[
              { value: "draft", label: "With your draft" },
              { value: "running", label: "In force now" },
            ]}
          />
          <p className="text-sm text-soft">{inDraft ? "This includes changes that are not committed yet." : "This is without your draft. Choose the draft to make changes."}</p>
        </div>
      )}
      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Tile label="Score" value={`${r.score}`} about={`of 100, ${word(r.score)}`} />
        <Tile label="Important" value={`${number("high")}`} about="to do first" />
        <Tile label="Look at it" value={`${number("medium")}`} about={`and ${number("low")} good to know`} />
        <Tile label="Checks passed" value={`${passed}`} about={`of ${r.checks.length}`} />
      </div>
      <Findings title="What makes it safer" list={security} inDraft={inDraft} changed={changed} onAccept={setAccept} empty="Nothing to do. Every check that applies here passed." />
      <Findings
        title="Advice on policies"
        list={open.filter((f) => f.kind === "policy")}
        inDraft={inDraft}
        changed={changed}
        onAccept={setAccept}
        empty={r.policiesSince ? `Nothing to do. The use of policies is on record since ${when(r.policiesSince)}, and one counts as unused after 30 days.` : "Nothing to do. The use of policies is not on record yet."}
      />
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
      <PageHead title="Security check" about="Also called a best practice assessment or policy optimizer: looks for settings that let attackers in, and for policies that are not used or allow too much. It changes nothing by itself, and nothing leaves the firewall." />
      {scope.kind !== "shared" && <Live />}
      <CollectionPage
        part
        name="securityCheck.accepted"
        keyField="finding"
        title="Accepted"
        about="Findings that are as you want them. They do not lower the score."
        noun="accepted finding"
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
