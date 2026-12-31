import { useQuery } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { client, take, useAction, useDraft } from "../api";
import { scope, live as onFirewall } from "../scope";
import type { Field } from "../form";
import { Button, Cell, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { names } from "./collections";
import { Section } from "./system";

const settings: Field[] = [
  { key: "enabled", label: "Look for attacks", type: "check", help: "Also choose detect or block in each policy whose traffic should be inspected" },
  {
    key: "blockSeverity",
    label: "Policies that block stop",
    type: "choice",
    none: "Major and critical attacks",
    options: () => [
      { value: "critical", label: "Only critical attacks" },
      { value: "minor", label: "Minor attacks and worse" },
      { value: "informational", label: "Everything a signature finds" },
    ],
    help: "The rest only raises an alert",
  },
  {
    key: "onFailure",
    label: "While the engine starts or is down, policies that block",
    type: "choice",
    none: "Let traffic pass without inspection",
    options: () => [{ value: "deny", label: "Stop all their traffic" }],
  },
  { key: "homeNetworks", label: "Networks to protect", type: "list", only: true, options: names("addresses"), help: "Empty means private networks and the networks of this firewall" },
  { key: "updateHours", label: "Update signatures every (hours)", type: "number", placeholder: "24" },
];

const lists: Field[] = [
  {
    key: "sources",
    label: "Signature sources",
    type: "items",
    help: "Empty means the free Emerging Threats list. A source is a .rules or .tar.gz file",
    fields: [
      { key: "name", label: "Name" },
      { key: "url", label: "Web address" },
    ],
  },
  {
    key: "exceptions",
    label: "Exceptions",
    type: "items",
    help: "The number of a signature is in the log",
    fields: [
      { key: "signature", label: "Signature number" },
      {
        key: "action",
        label: "Treatment",
        type: "choice",
        options: () => [
          { value: "ignore", label: "Ignore it" },
          { value: "detect", label: "Only raise an alert" },
          { value: "block", label: "Always block" },
        ],
      },
    ],
  },
];

export function Ips() {
  const draft = useDraft();
  const live = useQuery({ queryKey: ["ips"], queryFn: () => take(client.GET("/status/ips")), refetchInterval: 5000, enabled: onFirewall });
  const update = useAction(() => take(client.POST("/ips/update")));
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const engines = live.data?.engines ?? [];
  const used = config.policies.some((p) => p.ips && !p.disabled);
  return (
    <>
      <PageHead title="Intrusion prevention" about="Looks for known attacks in the traffic of the policies you choose, and can stop them.">
        <Button disabled={engines.length === 0 || update.isPending || scope.kind === "shared"} onClick={() => update.mutate()}>
          <RefreshCw size={16} /> Update signatures
        </Button>
      </PageHead>
      <div className="mb-4 space-y-2 empty:hidden">
        {update.error && <Notice tone="bad">{update.error.message}</Notice>}
        {config.ips?.enabled && !used && <Notice tone="warn">No policy inspects its traffic yet. Edit a policy and choose detect or block.</Notice>}
        {!config.ips?.enabled && used && <Notice tone="warn">Policies ask for inspection, but it is switched off. Their traffic passes without it.</Notice>}
      </div>
      {/* A shared configuration has no engines of its own. */}
      {scope.kind !== "shared" && (
        <>
          <Panel title="Engines">
            <Table head={["Policies that", "State", "Signatures", "Of these block"]} empty="Off. No policy in the running configuration uses inspection.">
              {engines.map((e) => (
                <tr key={e.mode}>
                  <Cell className="font-medium">{e.mode}</Cell>
                  <Cell>
                    <Tag tone={e.running ? "good" : "warn"}>{e.running ? "running" : "not running"}</Tag>
                  </Cell>
                  <Cell className="tabular-nums">
                    {e.running ? e.signatures.toLocaleString() : "—"}
                    {e.failed ? <p className="text-xs text-soft">{e.failed.toLocaleString()} not understood</p> : null}
                  </Cell>
                  <Cell className="tabular-nums">{e.running ? e.blocking.toLocaleString() : "—"}</Cell>
                </tr>
              ))}
            </Table>
          </Panel>
          {live.data && live.data.sources.length > 0 && (
            <Panel title="Downloads" className="mt-6">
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
      <div className="mt-6 grid items-start gap-5 xl:grid-cols-2">
        <Section part={{ key: "ips", title: "Settings", fields: settings }} config={config} />
        <Section part={{ key: "ips", title: "Signatures", fields: lists }} config={config} look="plain" />
      </div>
    </>
  );
}
