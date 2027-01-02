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
const ruleIn = (i: Item): Item => ({ ...targetsIn(i), action: i.refuse ? "refuse" : "" });
const ruleOut = ({ action, refuse: _, ...i }: Item): Item =>
  action === "refuse"
    ? { ...i, refuse: true, targets: undefined, balance: undefined, busyAt: undefined }
    : { ...i, message: undefined, targets: ((i.targets as Target[] | undefined) ?? []).filter((t) => t.provider || t.model).map((t) => `${t.provider ?? ""}/${(t.model ?? "").trim()}`) };

export function AiRules() {
  const answer = useTargetFields(false, (i) => !refuses(i));
  return (
    <CollectionPage
      name="aiGateway.rules"
      title="AI routing rules"
      about="Send questions to another model by who asks, when, how long they are and what they are about. The first rule that fits decides. Without one, the model that the program asked for answers."
      noun="rule"
      empty="No rules, so the model that a program asks for always answers."
      ordered
      fresh={() => ({ name: "", targets: ["/"] })}
      convert={{ in: ruleIn, out: ruleOut }}
      columns={[
        { head: "Name", cell: described },
        { head: "Asked for", cell: (i) => <Words of={i.models} any="any model" /> },
        { head: "Who", cell: (i) => <Words of={i.profiles} any="everybody" /> },
        { head: "About", cell: (i) => <Words of={i.promptClasses} any="anything" /> },
        { head: "Only", cell: (i) => <Words of={when(i)} any="always" /> },
        { head: "Then", cell: (i) => (i.refuse ? <Tag tone="bad">refuse</Tag> : <Targets of={i.targets as string[] | undefined} balance={i.balance} />) },
      ]}
      fields={[
        { ...nameField, placeholder: "code-to-opus" },
        descriptionField,
        { key: "models", label: "When programs ask for", type: "list", only: true, any: "Any model", options: models },
        { key: "profiles", label: "Who asks", type: "list", only: true, any: "Everybody", options: profiles },
        { key: "promptClasses", label: "What it is about", type: "list", only: true, any: "Anything", options: classes, help: "Prompt classes. The newest question counts" },
        { key: "during", label: "Only at these times", type: "list", only: true, any: "Always", options: timeRanges },
        { key: "action", label: "Then", type: "choice", none: "Another model answers", options: () => [{ value: "refuse", label: "Refuse the question" }] },
        { key: "message", label: "What the program shows", placeholder: "A rule of the AI gateway does not allow this", show: refuses },
        ...answer,
        { key: "minTokens", label: "Only from this many tokens", type: "number", placeholder: "Any length", more: true, help: "With everything said before. A page of text has about 500" },
        { key: "maxTokens", label: "Only up to this many tokens", type: "number", placeholder: "Any length", more: true },
        { key: "budgetUsed", label: "Only after this much of the budget is used, in percent", type: "number", placeholder: "Always", more: true, help: "Of the profile of who asks. So a cheaper model can answer the rest of the month" },
        { key: "busyAt", label: "Only while it has fewer questions at once than", type: "number", placeholder: "Always", more: true, show: (i) => !refuses(i), help: "The next rule, or the model, takes the rest. So a service can help a server of your own" },
        { key: "disabled", label: "Turn off without deleting", type: "check", more: true },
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
      about="Kinds of questions that routing rules can tell apart, such as programming and everyday questions. You give examples, and the gateway compares each question with them. This happens on the firewall."
      noun="prompt class"
      empty="No prompt classes, so rules can't look at what a question is about."
      fresh={() => ({ name: "", examples: [] })}
      convert={{ in: (i) => i, out: classOut }}
      columns={[
        { head: "Name", cell: described },
        { head: "Examples", cell: (i) => ((i.examples as string[] | undefined) ?? []).length },
        { head: "How well it works", live: true, cell: (i) => <Works name={String(i.name)} /> },
        { head: "Used by", cell: (i, c) => <Words of={(c.aiGateway?.rules ?? []).filter((r) => r.promptClasses?.includes(String(i.name))).map((r) => r.name)} any="no rule" /> },
      ]}
      fields={[
        { ...nameField, placeholder: "code" },
        descriptionField,
        { key: "examples", label: "Examples, one on each line", type: "paragraphs", placeholder: "Fix the bug in this function", help: "Write them as people would ask. About ten different ones work well" },
        { key: "certainty", label: "How clear it must be, in percent", type: "number", placeholder: "10", more: true, help: "Higher means that fewer questions count, with fewer mistakes" },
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
    <Panel title="Connect your programs" className="mt-4">
      <dl className="grid gap-x-8 gap-y-4 p-4 text-sm sm:grid-cols-2">
        {[
          { title: "Address for programs that use MCP", text: address },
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
        title="AI tool servers"
        about="Servers with tools for AI programs, such as your files, tickets or home automation (MCP). Programs reach all of them at one address, and the keys stay on the firewall."
        noun="tool server"
        empty="No tool servers. Add one that you run, or one of a service."
        fresh={() => ({ name: "", address: "" })}
        columns={[
          { head: "Name", cell: described },
          { head: "Address", cell: (i) => mono(i.address) },
          { head: "Key", cell: (i) => (i.key ? <Tag tone="good">saved</Tag> : <span className="text-soft">none</span>) },
          { head: "Who may use it", cell: (i, c) => <Words of={(c.aiGateway?.profiles ?? []).filter((p) => !p.disabled && p.tools?.includes(String(i.name))).map((p) => p.name)} any="nobody yet" /> },
        ]}
        fields={[
          { ...nameField, placeholder: "tickets", help: "Its tools start with this name" },
          descriptionField,
          { key: "address", label: "Address", placeholder: "http://192.168.1.20:8000/mcp" },
          { key: "key", label: "Key", help: "If the server wants one. It is not shown again after saving" },
          { key: "header", label: "Header for the key", placeholder: "Authorization", more: true },
          { key: "disabled", label: "Turn off without deleting", type: "check", more: true },
        ]}
      >
        <div className="mt-4 space-y-2 empty:hidden">
          <GatewayNotice />
          {Boolean(config?.aiGateway?.toolServers?.length) && !config?.aiGateway?.profiles?.some((p) => p.tools?.length) && (
            <Notice tone="info">
              <span>
                Nobody may use these yet. Choose them in a profile under <Link to="/ai-profiles">Who may use it</Link>.
              </span>
            </Notice>
          )}
        </div>
      </CollectionPage>
      {config && !asked && <Connect config={config} />}
    </>
  );
}
