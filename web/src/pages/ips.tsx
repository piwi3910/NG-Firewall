import { useQuery } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { useState } from "react";
import { client, type Config, drop, take, useAction, useDraft, useEdit, useRights } from "../api";
import { scope, live as onFirewall } from "../scope";
import { type Feed, useFeeds } from "../feeds";
import { Feature, type Mode, passing, PolicyModes, turn } from "../feature";
import { LogLink } from "../logs";
import type { Field } from "../form";
import { Select } from "../picker";
import type { components } from "../schema";
import { Button, Cell, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { addressObjects, names, offField } from "./collections";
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
  { key: "homeNetworks", label: "Protected networks (HOME_NET)", type: "list", only: true, options: addressObjects, help: texts.homeNetworks },
  { key: "updateHours", label: "Signature update interval (hours)", help: texts.updateHours, type: "number", placeholder: "24" },
];

const signatures = (feeds: Feed[]) => feeds.filter((f) => f.kind === "signatures");

const lists = (feeds: Feed[]): Field[] => [
  {
    key: "sources",
    label: "Rule sources",
    type: "items",
    of: "ips.sources",
    help: texts.sources,
    fields: [
      { key: "name", label: "Name", help: texts.name },
      { key: "catalog", label: "Source", help: texts.catalog, type: "choice", none: "Custom URL", options: () => signatures(feeds).map((f) => ({ value: f.name, label: f.title })), then: (v, i) => (v ? { url: "", key: "", name: i.name || v } : { key: "" }) },
      { key: "url", label: "URL", help: texts.url, show: (i) => !i.catalog },
      { key: "key", label: "Key", type: "password", help: texts.key, show: (i) => Boolean(signatures(feeds).find((f) => f.name === i.catalog)?.needs) },
      offField,
    ],
  },
  {
    key: "categories",
    label: "Category overrides",
    type: "items",
    help: texts.categories,
    fields: [
      { key: "name", label: "Category", help: texts.category, placeholder: "games" },
      {
        key: "action",
        label: "Action", help: texts.action,
        type: "choice",
        none: "By severity",
        options: () => [
          { value: "ignore", label: "Suppress" },
          { value: "detect", label: "Alert" },
          { value: "block", label: "Drop" },
        ],
      },
      { key: "zones", label: "Zones", type: "list", only: true, options: names("zones"), any: "All inspected traffic", help: texts.categoryZones, show: (i) => i.action !== "ignore" },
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

const actions = [
  { value: "", label: "By severity" },
  { value: "ignore", label: "Suppress" },
  { value: "detect", label: "Alert" },
  { value: "block", label: "Drop" },
];

/** The kinds of signatures that the sources have, each with what to do with it. */
function Categories({ of, config }: { of: components["schemas"]["IpsCategoryStatus"][]; config: Config }) {
  const edit = useEdit();
  const { operate } = useRights();
  const [find, setFind] = useState("");
  const set = (name: string, action: string) =>
    edit.mutate((c) => {
      const ips = (c.ips ??= { blockSeverity: "major", onFailure: "allow" });
      const l = (ips.categories ??= []);
      const x = l.find((y) => y.name === name);
      if (!x) {
        if (action) l.push({ name, action: action as "ignore" });
        return;
      }
      delete x.disabled;
      if (action) x.action = action as "ignore";
      else delete x.action;
      if (action === "ignore") delete x.zones;
      if (!x.action && !x.zones?.length) drop(l, (y) => y === x);
    });
  const shown = of.filter((x) => x.name.includes(find.trim().toLowerCase()));
  return (
    <Panel title="Categories" about={texts.categories} className="mt-4" actions={<input type="search" aria-label="Find a category" placeholder="Find a category" className="field w-44" value={find} onChange={(e) => setFind(e.target.value)} />}>
      {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
      <div className="max-h-96 overflow-y-auto">
        <Table sorts filtered head={["Category", "Signatures", "Set to drop", "Sources", "Zones", "Action"]} empty="No category matches.">
          {shown.map((x) => {
            const own = config.ips?.categories?.find((y) => y.name === x.name && !y.disabled);
            return (
              <tr key={x.name}>
                <Cell className="font-medium">{x.name}</Cell>
                <Cell sort={x.signatures} className="tabular-nums">{x.signatures.toLocaleString()}</Cell>
                <Cell sort={x.blocking} className="tabular-nums">{x.blocking.toLocaleString()}</Cell>
                <Cell className="text-sm">{x.sources.join(", ")}</Cell>
                <Cell className="text-sm">{own?.zones?.join(", ") || "All"}</Cell>
                <Cell className="w-0 py-1" sort={own?.action ?? ""}>
                  <Select label={`Action for ${x.name}`} className="w-36!" disabled={!operate || edit.isPending} value={own?.action ?? ""} options={actions} onChange={(v) => set(x.name, v)} />
                </Cell>
              </tr>
            );
          })}
        </Table>
      </div>
    </Panel>
  );
}

export function Ips() {
  const draft = useDraft();
  const live = useQuery({ queryKey: ["ips"], queryFn: () => take(client.GET("/status/ips")), refetchInterval: 5000, enabled: onFirewall });
  const feeds = useFeeds();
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
          {(live.data?.categories?.length ?? 0) > 0 && <Categories of={live.data!.categories!} config={config} />}
        </>
      )}
      <div className="mt-4 space-y-4">
        <Section part={{ key: "ips", title: "Settings", fields: settings }} config={config} />
        <Section part={{ key: "ips", title: "Signatures", fields: lists(feeds.data ?? []) }} config={config} look="plain" />
      </div>
    </>
  );
}
