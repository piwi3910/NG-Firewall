import { useQuery } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { client, type Config, take, useAction, useDraft } from "../api";
import { scope, live as onFirewall } from "../scope";
import { Feature, type Mode, passing, PolicyModes, turn } from "../feature";
import { LogLink } from "../logs";
import type { Field } from "../form";
import { Button, Cell, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { names, offField } from "./collections";
import { Section } from "./system";
import { texts } from "../texts/ips";

const settings: Field[] = [
  {
    key: "blockSeverity",
    label: "Minimum severity to block",
    type: "choice",
    none: "Major and critical",
    options: () => [
      { value: "critical", label: "Critical only" },
      { value: "minor", label: "Minor and above" },
      { value: "informational", label: "All signature matches" },
    ],
    help: texts.blockSeverity,
  },
  {
    key: "onFailure",
    label: "When the engine is unavailable", help: texts.onFailure,
    type: "choice",
    none: "Fail open: pass uninspected",
    options: () => [{ value: "deny", label: "Fail closed: drop" }],
  },
  { key: "homeNetworks", label: "Protected networks (HOME_NET)", type: "list", only: true, options: names("addresses"), help: texts.homeNetworks },
  { key: "updateHours", label: "Signature update interval (hours)", help: texts.updateHours, type: "number", placeholder: "24" },
];

const lists: Field[] = [
  {
    key: "sources",
    label: "Rule sources",
    type: "items",
    of: "ips.sources",
    help: texts.sources,
    fields: [
      { key: "name", label: "Name", help: texts.name },
      { key: "url", label: "URL", help: texts.url },
      offField,
    ],
  },
  {
    key: "exceptions",
    label: "Signature overrides",
    type: "items",
    help: texts.exceptions,
    fields: [
      { key: "signature", label: "Signature ID (SID)", help: texts.signature },
      {
        key: "action",
        label: "Action", help: texts.action,
        type: "choice",
        options: () => [
          { value: "ignore", label: "Suppress" },
          { value: "detect", label: "Alert" },
          { value: "block", label: "Drop" },
        ],
      },
      offField,
    ],
  },
];

type Inspection = "off" | "detect" | "block";

const modes: Mode<Inspection>[] = [
  { value: "off", label: "Off", about: texts.off },
  { value: "detect", label: "Detect (IDS)", advised: true, about: texts.detectIds },
  { value: "block", label: "Prevent (IPS)", about: texts.preventIps },
];

/** Every policy that is inspected follows the choice. The first time, those are all that let traffic through. */
function choose(c: Config, mode: Inspection) {
  turn(c, "ips", mode !== "off");
  if (mode === "off") return;
  const all = passing(c);
  const chosen = all.filter((p) => p.ips && p.ips !== "off");
  for (const p of chosen.length ? chosen : all.filter((p) => !p.disabled)) p.ips = mode;
}

export function Ips() {
  const draft = useDraft();
  const live = useQuery({ queryKey: ["ips"], queryFn: () => take(client.GET("/status/ips")), refetchInterval: 5000, enabled: onFirewall });
  const update = useAction(() => take(client.POST("/ips/update")));
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const engines = live.data?.engines ?? [];
  const used = passing(config).filter((p) => p.ips && p.ips !== "off" && !p.disabled);
  const mode = !config.ips?.enabled ? "off" : used.some((p) => p.ips === "block") ? "block" : "detect";
  return (
    <>
      <PageHead title="Intrusion prevention" about={texts.intrusionPrevention}>
        <Button disabled={engines.length === 0 || update.isPending || scope.kind === "shared"} onClick={() => update.mutate()}>
          <RefreshCw size={16} /> Update signatures
        </Button>
      </PageHead>
      <div className="mb-4 space-y-2 empty:hidden">
        {update.error && <Notice tone="bad">{update.error.message}</Notice>}
      </div>
      <Feature title="Mode" part="ips" value={mode} modes={modes} modules={["platform", "ips"]} onChange={choose}>
        {mode === "off" ? (
          used.length > 0 && <Notice tone="warn">Policies ask for inspection, but their traffic passes without it.</Notice>
        ) : used.length === 0 ? (
          <Notice tone="warn">Nothing is inspected yet. Choose the policies below.</Notice>
        ) : (
          <p className="text-sm text-soft">
            What it finds is in the <LogLink>log</LogLink>. {mode === "detect" && "If only real attacks show up there, change to Prevent (IPS)."}
          </p>
        )}
      </Feature>
      {mode !== "off" && (
        <PolicyModes
          title="Policies"
          about={texts.policies}
          value={(p) => p.ips ?? "none"}
          modes={[
            { value: "none", label: "Zone default" },
            { value: "off", label: "Disabled" },
            { value: "detect", label: "Detect" },
            { value: "block", label: "Prevent" },
          ]}
          onChange={(p, v) => {
            if (v === "none") delete p.ips;
            else p.ips = v;
          }}
        />
      )}
      {/* A shared configuration has no engines of its own. */}
      {scope.kind !== "shared" && (mode !== "off" || engines.length > 0) && (
        <>
          <Panel title="Engines">
            <Table head={["Policies that", "State", "Signatures", "Set to drop"]} empty="None. They start after the commit.">
              {engines.map((e) => (
                <tr key={e.mode}>
                  <Cell className="font-medium">{e.mode}</Cell>
                  <Cell>
                    <Tag tone={e.running ? "good" : "warn"}>{e.running ? "running" : "not running"}</Tag>
                  </Cell>
                  <Cell className="tabular-nums">
                    {e.running ? e.signatures.toLocaleString() : "—"}
                    {e.failed ? <p className="text-xs text-soft">{e.failed.toLocaleString()} failed to load</p> : null}
                  </Cell>
                  <Cell className="tabular-nums">{e.running ? e.blocking.toLocaleString() : "—"}</Cell>
                </tr>
              ))}
            </Table>
          </Panel>
          {live.data && live.data.sources.length > 0 && (
            <Panel title="Rule updates" className="mt-4">
              <Table head={["Source", "Signatures", "Last update"]} empty="">
                {live.data.sources.map((s) => (
                  <tr key={s.name}>
                    <Cell className="font-medium">{s.name}</Cell>
                    <Cell className="tabular-nums">{s.signatures.toLocaleString()}</Cell>
                    <Cell>
                      {s.updated ? when(s.updated) : "never"}
                      {s.error && <p className="max-w-sm text-xs text-bad">{s.error}</p>}
                    </Cell>
                  </tr>
                ))}
              </Table>
            </Panel>
          )}
        </>
      )}
      <div className="mt-4 space-y-4">
        <Section part={{ key: "ips", title: "Settings", fields: settings }} config={config} />
        <Section part={{ key: "ips", title: "Signatures", fields: lists }} config={config} look="plain" />
      </div>
    </>
  );
}
