import { useQuery } from "@tanstack/react-query";
import { useContext } from "react";
import { Link } from "react-router";
import { client, type Config, take, useDraft, useEdit, useRights } from "../api";
import { CollectionPage, Words } from "../collection";
import type { Item } from "../form";
import { Making, making } from "../making";
import { timeRanges } from "../policy";
import { Button, CopyButton, Notice, Panel, Tag } from "../ui";
import { described, GatewayNotice, models, type Target, Targets, targetsIn, useGateway, useTargetFields } from "./ai";
import { descriptionField, nameField } from "./collections";
import { mono } from "./live";

const profiles = making((c) => (c.aiGateway?.profiles ?? []).map((x) => ({ value: x.name })), "aiGateway.profiles");
const classes = making((c) => (c.aiGateway?.promptClasses ?? []).map((x) => ({ value: x.name })), "aiGateway.promptClasses");

const n = (v: unknown) => Number(v).toLocaleString("en");

/** When a rule counts, in words, without the lists that have a column. */
function when(i: Item): string[] {
  const [least, most] = [i.minTokens, i.maxTokens];
  return [
    ...((i.during as string[] | undefined) ?? []),
    ...(least && most ? [`${n(least)} to ${n(most)} tokens`] : least ? [`from ${n(least)} tokens`] : most ? [`up to ${n(most)} tokens`] : []),
    ...(i.budgetUsed ? [`budget ${n(i.budgetUsed)}% used`] : []),
    ...(i.busyAt ? [`fewer than ${n(i.busyAt)} at once`] : []),
  ];
}

const refuses = (i: Item) => i.action === "refuse";
const ruleIn = (i: Item): Item => ({ ...targetsIn(i), action: i.refuse ? "reject" : "" });
const ruleOut = ({ action, refuse: _, ...i }: Item): Item =>
  action === "refuse"
    ? { ...i, refuse: true, targets: undefined, balance: undefined, busyAt: undefined }
    : { ...i, message: undefined, targets: ((i.targets as Target[] | undefined) ?? []).filter((t) => t.provider || t.model).map((t) => `${t.provider ?? ""}/${(t.model ?? "").trim()}`) };

export function AiRules() {
  const answer = useTargetFields(false, (i) => !refuses(i));
  return (
    <CollectionPage
      name="aiGateway.rules"
      title="Model routing rules"
      about="The first match decides. Without a match, the model that the program asked for answers."
      noun="rule"
      empty="No rules, so the model that a program asks for always answers."
      ordered
      fresh={() => ({ name: "", targets: ["/"] })}
      convert={{ in: ruleIn, out: ruleOut }}
      columns={[
        { head: "Name", cell: described },
        { head: "Requested model", cell: (i) => <Words of={i.models} any="any model" /> },
        { head: "Source", cell: (i) => <Words of={i.profiles} any="everybody" /> },
        { head: "Prompt class", cell: (i) => <Words of={i.promptClasses} any="anything" /> },
        { head: "Conditions", cell: (i) => <Words of={when(i)} any="always" /> },
        { head: "Action", cell: (i) => (i.refuse ? <Tag tone="bad">reject</Tag> : <Targets of={i.targets as string[] | undefined} balance={i.balance} />) },
      ]}
      fields={[
        { ...nameField, placeholder: "code-to-opus" },
        descriptionField,
        { key: "models", label: "Requested model", type: "list", only: true, any: "Any model", options: models },
        { key: "profiles", label: "Source", type: "list", only: true, any: "Any", options: profiles },
        { key: "promptClasses", label: "Prompt class", type: "list", only: true, any: "Any", options: classes, help: "Prompt classes. The newest question counts" },
        { key: "during", label: "Schedule", type: "list", only: true, any: "Always", options: timeRanges },
        { key: "action", label: "Action", type: "choice", none: "Rewrite to model", options: () => [{ value: "refuse", label: "Reject the request" }] },
        { key: "message", label: "Error message", placeholder: "A rule of the AI gateway does not allow this", show: refuses },
        ...answer,
        { key: "minTokens", label: "Minimum prompt tokens", type: "number", placeholder: "Any length", more: true, help: "With everything said before. A page of text has about 500" },
        { key: "maxTokens", label: "Maximum prompt tokens", type: "number", placeholder: "Any length", more: true },
        { key: "budgetUsed", label: "Budget used above (%)", type: "number", placeholder: "Always", more: true, help: "Of the profile of who asks. So a cheaper model can answer the rest of the month" },
        { key: "busyAt", label: "Maximum concurrent requests", type: "number", placeholder: "Always", more: true, show: (i) => !refuses(i), help: "The next rule, or the model, takes the rest. So a service can help a server of your own" },
        { key: "disabled", label: "Disabled", type: "check", more: true },
      ]}
    >
      <div className="mt-4 space-y-2 empty:hidden">
        <GatewayNotice />
      </div>
    </CollectionPage>
  );
}

/** How well examples tell the kinds apart. */
function useReports() {
  const on = useGateway().data?.working;
  const some = Boolean(useDraft().data?.config.aiGateway?.promptClasses?.length);
  return useQuery({ queryKey: ["ai-classes"], queryFn: () => take(client.GET("/status/ai-gateway/prompt-classes")), enabled: Boolean(on && some), refetchInterval: 15_000, retry: false });
}

function Works({ name }: { name: string }) {
  const all = useReports().data;
  const r = all?.find((x) => x.name === name);
  if (!r) return <span className="text-soft">not known yet</span>;
  if (r.like) return <Tag tone="warn">{`almost the same as ${r.like}`}</Tag>;
  if (all!.length < 2) return <span className="text-soft">needs another class to compare with</span>;
  const good = Math.min(r.recognized, r.trust);
  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      <Tag tone={good >= 0.85 ? "good" : good >= 0.7 ? "warn" : "bad"}>{good >= 0.85 ? "good" : good >= 0.7 ? "fair" : "poor"}</Tag>
      <span className="text-xs text-soft">
        {Math.round(r.recognized * r.examples)} of {r.examples} examples recognized
      </span>
    </span>
  );
}

const classOut = (i: Item): Item => ({ ...i, examples: ((i.examples as string[] | undefined) ?? []).map((t) => t.trim()).filter(Boolean) });

/** Two kinds that most people can use, so that nobody has to start with an empty page. */
const starters = [
  {
    name: "code",
    description: "Programming",
    examples: ["Fix the bug in this function", "Write a Python script that renames files", "Why does this test fail?", "Refactor this class to use an interface", "Explain this stack trace", "Add a unit test for the parser", "How do I join two tables in SQL?", "Convert this JavaScript to TypeScript", "The build fails with a linker error", "Write a regular expression for dates"],
  },
  {
    name: "everyday",
    description: "Everything that is not about programming",
    examples: ["Write a friendly email to my landlord", "What can I cook with chicken and rice?", "Summarize this article", "Translate this letter into French", "Plan a weekend trip with two children", "Explain how a heat pump works", "Help me with an invitation for a birthday", "What is the capital of Peru?", "Make this text shorter and more polite", "Give me ideas for a present"],
  },
];

export function AiClasses() {
  const report = useReports();
  const edit = useEdit();
  const { operate } = useRights();
  const none = !useDraft().data?.config.aiGateway?.promptClasses?.length;
  return (
    <CollectionPage
      name="aiGateway.promptClasses"
      title="Prompt classes"
      about="Kinds of questions for routing rules, learned from your examples."
      noun="prompt class"
      empty="No prompt classes, so rules can't look at what a question is about."
      fresh={() => ({ name: "", examples: [] })}
      convert={{ in: (i) => i, out: classOut }}
      columns={[
        { head: "Name", cell: described },
        { head: "Examples", cell: (i) => ((i.examples as string[] | undefined) ?? []).length },
        { head: "Accuracy", live: true, cell: (i) => <Works name={String(i.name)} /> },
        { head: "Used by", cell: (i, c) => <Words of={(c.aiGateway?.rules ?? []).filter((r) => r.promptClasses?.includes(String(i.name))).map((r) => r.name)} any="no rule" /> },
      ]}
      fields={[
        { ...nameField, placeholder: "code" },
        descriptionField,
        { key: "examples", label: "Example prompts, one per line", type: "paragraphs", placeholder: "Fix the bug in this function", help: "Write them as people would ask. About ten different ones work well" },
        { key: "certainty", label: "Similarity threshold (%)", type: "number", placeholder: "10", more: true, help: "Higher means that fewer questions count, with fewer mistakes" },
      ]}
    >
      <div className="mt-4 space-y-2 empty:hidden">
        <GatewayNotice />
        {report.error && <Notice tone="warn">{report.error.message}</Notice>}
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        {none && operate && (
          <Notice tone="info">
            <span className="flex flex-wrap items-center justify-between gap-3">
              <span>Start with two classes that have examples already: programming, and everything else.</span>
              <Button disabled={edit.isPending} onClick={() => edit.mutate((c) => void ((c.aiGateway ??= {} as NonNullable<Config["aiGateway"]>).promptClasses = starters))}>
                Add both
              </Button>
            </span>
          </Notice>
        )}
      </div>
    </CollectionPage>
  );
}

/** How a program gets the tools. */
function Connect({ config }: { config: Config }) {
  if (!useGateway().data?.enabled) return null;
  const address = `http://${window.location.hostname}:${config.aiGateway?.port ?? 4000}/v1/mcp`;
  return (
    <Panel title="Client configuration" className="mt-4">
      <dl className="grid gap-x-8 gap-y-4 p-4 text-sm sm:grid-cols-2">
        {[
          { title: "MCP endpoint", text: address },
          { title: "Claude Code", text: `claude mcp add --transport http firewall ${address}` },
        ].map((l) => (
          <div key={l.title} className="min-w-0">
            <dt className="text-soft">{l.title}</dt>
            <dd className="mt-1 flex items-center gap-2 font-mono break-all">
              {l.text} <CopyButton text={l.text} />
            </dd>
          </div>
        ))}
      </dl>
    </Panel>
  );
}

export function AiTools() {
  const config = useDraft().data?.config;
  const asked = useContext(Making);
  return (
    <>
      <CollectionPage
        name="aiGateway.toolServers"
        title="MCP servers"
        about="MCP servers, all reached at one address. The keys stay on the firewall."
        noun="MCP server"
        empty="No tool servers. Add one that you run, or one of a service."
        fresh={() => ({ name: "", address: "" })}
        columns={[
          { head: "Name", cell: described },
          { head: "Address", cell: (i) => mono(i.address) },
          { head: "Key", cell: (i) => (i.key ? <Tag tone="good">saved</Tag> : <span className="text-soft">none</span>) },
          { head: "Access profiles", cell: (i, c) => <Words of={(c.aiGateway?.profiles ?? []).filter((p) => !p.disabled && p.tools?.includes(String(i.name))).map((p) => p.name)} any="none" /> },
        ]}
        fields={[
          { ...nameField, placeholder: "tickets", help: "Its tools start with this name" },
          descriptionField,
          { key: "address", label: "Address", placeholder: "http://192.168.1.20:8000/mcp" },
          { key: "key", label: "Key", help: "If the server wants one. It is not shown again after saving" },
          { key: "header", label: "Authentication header", placeholder: "Authorization", more: true },
          { key: "disabled", label: "Disabled", type: "check", more: true },
        ]}
      >
        <div className="mt-4 space-y-2 empty:hidden">
          <GatewayNotice />
          {Boolean(config?.aiGateway?.toolServers?.length) && !config?.aiGateway?.profiles?.some((p) => p.tools?.length) && (
            <Notice tone="info">
              <span>
                Nobody may use these yet. Choose them in a profile under <Link to="/ai-profiles">Access profiles</Link>.
              </span>
            </Notice>
          )}
        </div>
      </CollectionPage>
      {config && !asked && <Connect config={config} />}
    </>
  );
}
