import { useQuery } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { Link } from "react-router";
import { client, type Config, take, useAction, useDraft } from "../api";
import { scope, live as onFirewall } from "../scope";
import { Feature, type Mode, passing, PolicyModes, turn } from "../feature";
import type { Field } from "../form";
import { Button, Cell, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { names, offField } from "./collections";
import { Section } from "./system";

const settings: Field[] = [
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
      offField,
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
      offField,
    ],
  },
];

type Inspection = "off" | "detect" | "block";

const modes: Mode<Inspection>[] = [
  { value: "off", label: "Off", about: "Traffic passes without inspection. Uses no memory." },
  { value: "detect", label: "Detect only", advised: true, about: "Writes attacks to the log and stops nothing. Use it for some days to see if normal traffic is taken for an attack." },
  { value: "block", label: "Detect and block", about: "Also stops the connections of serious attacks." },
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
      <PageHead title="Intrusion prevention" about="An IPS and IDS: Suricata looks for known attacks in the traffic of the policies you choose, and can stop them.">
        <Button disabled={engines.length === 0 || update.isPending || scope.kind === "shared"} onClick={() => update.mutate()}>
          <RefreshCw size={16} /> Update signatures
        </Button>
      </PageHead>
      <div className="mb-4 space-y-2 empty:hidden">
        {update.error && <Notice tone="bad">{update.error.message}</Notice>}
      </div>
      <Feature title="Look for attacks" part="ips" value={mode} modes={modes} modules={["platform", "ips"]} onChange={choose}>
        {mode === "off" ? (
          <p className="text-sm text-soft">
            On, it takes about 700 MB of memory, and Kubernetes as much for all modules together. It starts one to two minutes after the commit, and traffic passes meanwhile.
            {used.length > 0 && " Policies ask for inspection now, but their traffic passes without it."}
          </p>
        ) : used.length === 0 ? (
          <Notice tone="warn">Nothing is inspected yet. Choose the policies below.</Notice>
        ) : (
          <p className="text-sm text-soft">
            What it finds is in the <Link to="/log">log</Link>. {mode === "detect" && "If only real attacks show up there, change to Detect and block."}
          </p>
        )}
      </Feature>
      {mode !== "off" && (
        <PolicyModes
          title="Traffic to inspect"
          about="Each policy has its own choice, so you can start blocking with one of them. It is the same setting as in the policy itself. As its zones follows the standard between them on the page Policies, and without one the traffic is not inspected."
          value={(p) => p.ips ?? "none"}
          modes={[
            { value: "none", label: "As its zones" },
            { value: "off", label: "Never" },
            { value: "detect", label: "Detect" },
            { value: "block", label: "Block" },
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
            <Table head={["Policies that", "State", "Signatures", "Of these block"]} empty="None. They start after the commit.">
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
