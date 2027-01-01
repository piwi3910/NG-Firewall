import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useContext, useState } from "react";
import { Link } from "react-router";
import { client, type Config, take, useDraft } from "../api";
import { Part, type Range, ranges, storedRange, storeRange, Tile } from "../card";
import { Bar, colors, Legend, Ranking, Spark, TimeChart } from "../charts";
import { CollectionPage, Words } from "../collection";
import { Feature, PolicyModes, turn } from "../feature";
import type { Field, Item } from "../form";
import { Making, making } from "../making";
import { people } from "../objects";
import { openAt } from "../policy";
import type { components } from "../schema";
import { live as onFirewall } from "../scope";
import { Choice, CopyButton, Notice, PageHead, Panel, Tag } from "../ui";
import { descriptionField, disabledField, nameField, names } from "./collections";
import { mono } from "./live";
import { Section } from "./system";

type Used = components["schemas"]["AiUsed"];

const services: Record<string, string> = {
  anthropic: "Anthropic (Claude)",
  openai: "OpenAI",
  gemini: "Google Gemini",
  openrouter: "OpenRouter",
  mistral: "Mistral",
  groq: "Groq",
  deepseek: "DeepSeek",
  xai: "xAI (Grok)",
  other: "Another one, or a server of your own",
};
const masks: Record<string, string> = { emails: "Email addresses", cards: "Card numbers", accounts: "Bank accounts (IBAN)", keys: "API keys and private keys" };
const periods: Record<string, string> = { day: "day", week: "week", month: "month" };

export const providers = making((c) => (c.aiGateway?.providers ?? []).map((x) => ({ value: x.name })), "aiGateway.providers");
export const models = making((c) => (c.aiGateway?.models ?? []).map((x) => ({ value: x.name })), "aiGateway.models");

export const toolServers = making((c) => (c.aiGateway?.toolServers ?? []).map((x) => ({ value: x.name })), "aiGateway.toolServers");

export const described = (i: Item) => (
  <>
    <span className="font-medium break-words">{String(i.name)}</span>
    {i.description ? <p className="text-xs text-soft">{String(i.description)}</p> : null}
  </>
);

/** What a profile may use, in words. */
function limits(i: Item): string[] {
  const b = (i.budget ?? {}) as { period?: string; tokens?: number; dollars?: number };
  const each = `each ${periods[b.period || "month"]}`;
  const n = (v: unknown) => Number(v).toLocaleString("en");
  return [
    ...(b.dollars ? [`$${n(b.dollars)} ${each}`] : []),
    ...(b.tokens ? [`${n(b.tokens)} tokens ${each}`] : []),
    ...(i.requestsPerMinute ? [`${n(i.requestsPerMinute)} requests a minute`] : []),
    ...(i.tokensPerMinute ? [`${n(i.tokensPerMinute)} tokens a minute`] : []),
  ];
}

const settings: Field[] = [
  { key: "from", label: "Zones that may use it", type: "list", only: true, options: names("zones"), help: "No policy is needed for it" },
  { key: "port", label: "Port", type: "number", placeholder: "4000" },
  {
    key: "onFailure",
    label: "While it does not run, requests that policies send here",
    type: "choice",
    none: "Go straight to the service",
    options: () => [{ value: "deny", label: "Are refused" }],
  },
];


export const useGateway = () => useQuery({ queryKey: ["ai-gateway"], queryFn: () => take(client.GET("/status/ai-gateway")), refetchInterval: 5000, enabled: onFirewall });
export const useAiUsage = (range: Range, on = true) =>
  useQuery({ queryKey: ["ai-usage", range], queryFn: () => take(client.GET("/status/ai-gateway/usage", { params: { query: { range } } })), refetchInterval: 15_000, placeholderData: keepPreviousData, enabled: on, retry: false });

export function GatewayState() {
  const s = useGateway().data;
  if (!s) return null;
  return (
    <>
      <Tag tone={s.working ? "good" : s.enabled ? (s.error ? "bad" : "warn") : "plain"}>{s.working ? "working" : !s.enabled ? "off" : s.error ? "not working" : "starting"}</Tag>
      {s.working && s.settled === false && <Tag tone="warn">taking over new settings</Tag>}
    </>
  );
}

/** What a page about the gateway says while it is off or has a problem. */
export function GatewayNotice({ off }: { off?: string }) {
  const g = useGateway();
  if (g.error) return <Notice tone="bad">{g.error.message}</Notice>;
  if (g.data?.error) return <Notice tone={g.data.working ? "warn" : "bad"}>{g.data.error}</Notice>;
  if (g.data && !g.data.enabled && off)
    return (
      <Notice tone="info">
        {off} <Link to="/ai">Turn on the AI gateway</Link>
      </Notice>
    );
  return null;
}

// ---- usage ----

export const dollars = (v: number) => `$${v.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: v > 0 && v < 0.1 ? 4 : 2 })}`;
export const many = (v: number) => (v >= 1e6 ? `${(v / 1e6).toFixed(v >= 1e7 ? 0 : 1)} M` : v >= 10_000 ? `${Math.round(v / 1000)} k` : Math.round(v).toLocaleString());
const nobody = { models: "Not known", profiles: "No profile", people: "Not known" };

const measures = [
  { value: "dollars", label: "Cost", of: (u: Used) => u.dollars, text: dollars },
  { value: "tokens", label: "Tokens", of: (u: Used) => u.inputTokens + u.outputTokens, text: many },
  { value: "requests", label: "Requests", of: (u: Used) => u.requests, text: many },
] as const;
type Measure = (typeof measures)[number]["value"];

/** How much of each budget is used. */
function Budgets({ of }: { of: components["schemas"]["AiBudgetStatus"][] }) {
  if (!of.length) return <p className="px-4 py-6 text-center text-sm text-soft">No profile has a budget.</p>;
  return (
    <ul className="divide-y divide-line">
      {of.map((b) => {
        const parts = [
          ...(b.dollars ? [{ used: b.dollarsUsed / b.dollars, text: `${dollars(b.dollarsUsed)} of ${dollars(b.dollars)}` }] : []),
          ...(b.tokens ? [{ used: b.tokensUsed / b.tokens, text: `${many(b.tokensUsed)} of ${many(b.tokens)} tokens` }] : []),
        ];
        return (
          <li key={b.profile} className="px-4 py-2.5 text-sm">
            <p className="flex items-baseline justify-between gap-3">
              <Link to={openAt("/ai-profiles", "aiGateway.profiles", b.profile)}>{b.profile}</Link>
              <span className="text-xs text-soft">since {new Date(b.since).toLocaleDateString(undefined, { day: "numeric", month: "short" })}</span>
            </p>
            {parts.map((p) => (
              <div key={p.text} className="mt-1.5">
                <p className="mb-1 flex justify-between gap-3 text-xs">
                  <span>{p.text}</span>
                  <span className={p.used >= 1 ? "text-bad" : "text-soft"}>{p.used >= 1 ? "used up" : `${Math.round(p.used * 100)}%`}</span>
                </p>
                <Bar share={p.used} label={`Budget of ${b.profile}`} color={p.used >= 0.9 ? colors.stopped : colors.plain} />
              </div>
            ))}
          </li>
        );
      })}
    </ul>
  );
}

/** What the gateway was used for, by whom, and what it cost. */
export function AiUsage() {
  const [range, setRange] = useState<Range>(storedRange);
  const [by, setBy] = useState<Measure>("dollars");
  const on = Boolean(useGateway().data?.working);
  const q = useAiUsage(range, on);
  const u = q.data;
  const from = Date.parse(u?.from ?? "") || 0;
  const step = (u?.stepSeconds ?? 60) * 1000;
  const empty = !on ? "The gateway is not running." : q.isPending ? "Loading…" : "Nobody used it in this time.";
  const measure = measures.find((m) => m.value === by)!;
  const values = { dollars: u?.dollars, tokens: u?.tokens, requests: u?.requests }[by] ?? [];
  const series = [{ label: measure.label, color: colors.plain, values }];
  const results = [
    { label: "Answered", color: colors.plain, values: u?.requests ?? [] },
    { label: "Refused here", color: colors.stopped, values: u?.refused ?? [] },
    { label: "Failed at the service", color: colors.send, values: u?.failed ?? [] },
  ];
  const list = (l: Used[] | undefined, none: string) =>
    [...(l ?? [])]
      .sort((a, b) => measure.of(b) - measure.of(a) || b.requests - a.requests)
      .slice(0, 10)
      .map((x) => ({ key: x.key, label: x.key || none, value: measure.of(x), text: measure.text(measure.of(x)), title: `${many(x.requests)} requests, ${many(x.inputTokens)} tokens in and ${many(x.outputTokens)} out, ${dollars(x.dollars)}` }));
  return (
    <>
      <PageHead title="AI usage" about="What programs on your network asked AI services through the gateway, who did, and what it cost. Questions and answers are never stored.">
        <GatewayState />
        <Choice
          label="Time"
          value={range}
          options={ranges}
          onChange={(v) => {
            setRange(v);
            storeRange(v);
          }}
        />
      </PageHead>
      <div className="mb-4 space-y-2 empty:hidden">
        <GatewayNotice off="Nothing is counted while the gateway is off." />
        {on && q.error && <Notice tone="bad">{q.error.message}</Notice>}
      </div>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <Tile label="Cost" value={u ? dollars(u.total.dollars) : "—"} about={u?.unpriced ? `without ${many(u.unpriced)} requests with no known price` : undefined}>
          <Spark values={u?.dollars ?? []} />
        </Tile>
        <Tile label="Tokens" value={u ? many(u.total.inputTokens + u.total.outputTokens) : "—"} about={u && `${many(u.total.inputTokens)} in, ${many(u.total.outputTokens)} out`}>
          <Spark values={u?.tokens ?? []} />
        </Tile>
        <Tile label="Requests" value={u ? many(u.total.requests) : "—"}>
          <Spark values={u?.requests ?? []} />
        </Tile>
        <Tile label="Refused or failed" value={u ? many(u.totalRefused + u.totalFailed) : "—"} about={u && `${many(u.totalRefused)} over a limit or not allowed`}>
          <Spark values={(u?.refused ?? []).map((v, i) => v + (u?.failed[i] ?? 0))} color={colors.stopped} />
        </Tile>
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <span className="text-sm text-soft">Compare by</span>
        <Choice label="Compare by" value={by} options={measures.map(({ value, label }) => ({ value, label }))} onChange={setBy} />
      </div>
      <div className="mt-3 grid gap-3 xl:grid-cols-2">
        <Part title={`${measure.label} over time`}>
          <div className="h-52">
            <TimeChart label={`${measure.label} over time`} bars series={series} from={from} step={step} format={measure.text} empty={empty} />
          </div>
        </Part>
        <Part title="What became of the requests" more={<Legend series={results} />}>
          <div className="h-52">
            <TimeChart label="What became of the requests" bars series={results} from={from} step={step} format={many} empty={empty} />
          </div>
        </Part>
      </div>
      <div className="mt-3 grid gap-3 md:grid-cols-2 2xl:grid-cols-4">
        <Part title="People and devices">
          <Ranking rows={list(u?.people, nobody.people)} empty={empty} />
        </Part>
        <Part title="Models">
          <Ranking rows={list(u?.models, nobody.models)} empty={empty} />
        </Part>
        <Part title="Profiles">
          <Ranking rows={list(u?.profiles, nobody.profiles)} empty={empty} />
        </Part>
        <Part title="Budgets">{u ? <Budgets of={u.budgets} /> : <p className="px-4 py-6 text-center text-sm text-soft">{empty}</p>}</Part>
      </div>
    </>
  );
}

// ---- the lists ----

const perform = (i: Item) => (i.type === "other" ? mono(i.address) : services[String(i.type)]);

export const AiProviders = () => (
  <CollectionPage
    name="aiGateway.providers"
    title="AI providers"
    about="Services that answer, each with the key of your account there, and servers of your own. Programs on your network never see these keys."
    noun="provider"
    empty="No providers. Add the service where you have an account, or a server of your own such as Ollama."
    fresh={() => ({ name: "", type: "anthropic" })}
    columns={[
      { head: "Name", cell: described },
      { head: "Service", cell: perform },
      { head: "Key", cell: (i) => (i.key ? <Tag tone="good">saved</Tag> : <span className="text-soft">none</span>) },
      {
        head: "Models it answers",
        cell: (i, c) => <Words of={(c.aiGateway?.models ?? []).filter((m) => m.targets?.some((t) => t.startsWith(`${String(i.name)}/`))).map((m) => m.name)} any="none yet" />,
      },
    ]}
    fields={[
      { ...nameField, placeholder: "anthropic" },
      descriptionField,
      { key: "type", label: "Service", type: "choice", options: () => Object.entries(services).map(([value, label]) => ({ value, label })), help: "Another one must understand the OpenAI format, as Ollama and vLLM do" },
      { key: "address", label: "Address", placeholder: "http://192.168.1.20:11434/v1", show: (i) => i.type === "other" },
      { key: "key", label: "API key", help: "You make it on the website of the service. It is not shown again after saving. A server of your own often needs none" },
      disabledField,
    ]}
  />
);

export type Target = { provider?: string; model?: string };
export const targetsIn = (i: Item): Item => ({
  ...i,
  targets: ((i.targets as string[] | undefined) ?? []).map((t) => {
    const at = t.indexOf("/");
    return at < 0 ? { provider: "", model: t } : { provider: t.slice(0, at), model: t.slice(at + 1) };
  }),
});
const targetsOut = (i: Item): Item => ({
  ...i,
  targets: ((i.targets as Target[] | undefined) ?? []).filter((t) => t.provider || t.model).map((t) => `${t.provider ?? ""}/${(t.model || String(i.name ?? "")).trim()}`),
});

/** What servers of your own have, by provider. */
function useOffered(): Record<string, string[]> | undefined {
  const config = useDraft().data?.config;
  const working = useGateway().data?.working;
  // Only servers that need no key say what they have.
  const open = (config?.aiGateway?.providers ?? []).filter((p) => p.type === "other" && !p.key).map((p) => p.name);
  return useQuery({
    queryKey: ["ai-offered", open],
    queryFn: async () => Object.fromEntries(await Promise.all(open.map(async (name) => [name, await take(client.GET("/status/ai-gateway/providers/{name}/models", { params: { path: { name } } })).catch(() => [])] as const))),
    enabled: Boolean(working && open.length),
    staleTime: 60_000,
  }).data;
}

const shares: Record<string, { label: string; short: string }> = {
  spread: { label: "All take turns, one for each conversation", short: "in turns" },
  "least-busy": { label: "The one with the least to do", short: "the least busy" },
  fastest: { label: "The one that answers soonest", short: "the fastest" },
};

/** Who answers, for a model or a rule. same says that an empty model is the name of the entry. */
export function useTargetFields(same: boolean, show?: (i: Item) => boolean): Field[] {
  const offered = useOffered();
  return [
    {
      key: "targets",
      label: "Answered by",
      type: "items",
      show,
      fields: [
        { key: "provider", label: "Provider", type: "choice", options: providers },
        { key: "model", label: "Its name there", placeholder: same ? "The same name" : "claude-opus-5-6", options: (_, i) => (offered?.[String(i.provider)] ?? []).map((value) => ({ value })) },
      ],
      help: "If one fails, another one answers",
    },
    {
      key: "balance",
      label: "With several, first ask",
      type: "choice",
      none: "The first in the list",
      options: () => Object.entries(shares).map(([value, x]) => ({ value, label: x.label })),
      show: (i) => (!show || show(i)) && ((i.targets as unknown[] | undefined) ?? []).length > 1,
    },
  ];
}

/** The targets of a model or a rule, as they are asked. */
export function Targets({ of, balance }: { of?: string[]; balance?: unknown }) {
  if (!of?.length) return <span className="text-soft">nobody</span>;
  const share = shares[String(balance)];
  return (
    <>
      <ol className="space-y-1">
        {of.map((t, n) => (
          <li key={t} className="flex items-baseline gap-2">
            {of.length > 1 && !share && <span className="text-xs text-soft">{n === 0 ? "first" : "then"}</span>}
            <span className="font-mono text-sm whitespace-nowrap">{t.slice(t.indexOf("/") + 1)}</span>
            <span className="text-xs whitespace-nowrap text-soft">at {t.slice(0, t.indexOf("/"))}</span>
          </li>
        ))}
      </ol>
      {of.length > 1 && share && <p className="mt-1 text-xs text-soft">{share.short}</p>}
    </>
  );
}

export function AiModels() {
  const answer = useTargetFields(true);
  return (
    <CollectionPage
      name="aiGateway.models"
      title="AI models"
      about="Names that programs can ask for, and who answers. With several, the next one answers when the one before it fails."
      noun="model"
      empty="No models. Add the ones that programs may ask for."
      fresh={() => ({ name: "", targets: ["/"] })}
      convert={{ in: targetsIn, out: targetsOut }}
      columns={[
        { head: "Name", cell: described },
        {
          head: "Answered by",
          cell: (i) => <Targets of={i.targets as string[] | undefined} balance={i.balance} />,
        },
        {
          head: "Who may use it",
          cell: (i, c) => <Words of={(c.aiGateway?.profiles ?? []).filter((p) => !p.disabled && (!p.models?.length || p.models.includes(String(i.name)))).map((p) => p.name)} any="nobody" />,
        },
      ]}
      fields={[
        { key: "name", label: "Name", placeholder: "claude-sonnet-5-6", help: "What programs ask for. This can be the real name of a model, or your own, such as fast" },
        descriptionField,
        ...answer,
        disabledField,
      ]}
    />
  );
}

/** How much of its budget a profile used. */
function Spent({ name }: { name: string }) {
  const b = useAiUsage("day", Boolean(useGateway().data?.working)).data?.budgets.find((x) => x.profile === name);
  if (!b || (!b.dollars && !b.tokens)) return <span className="text-soft">—</span>;
  const used = Math.max(b.dollars ? b.dollarsUsed / b.dollars : 0, b.tokens ? b.tokensUsed / b.tokens : 0);
  return <Tag tone={used >= 1 ? "bad" : used >= 0.9 ? "warn" : "plain"}>{used >= 1 ? "used up" : `${Math.round(used * 100)}%`}</Tag>;
}

export const AiProfiles = () => (
  <CollectionPage
    name="aiGateway.profiles"
    title="Who may use AI"
    about="The first profile that fits decides which models somebody gets, and how much. Without one that fits, the gateway refuses."
    noun="profile"
    empty="No profiles, so nobody can use the gateway yet."
    ordered
    fresh={() => ({ name: "" })}
    columns={[
      { head: "Name", cell: described },
      { head: "Who", cell: (i) => <Words of={i.users} any="anybody" /> },
      { head: "Devices", cell: (i) => <Words of={i.sources} any="any" /> },
      { head: "Models", cell: (i) => <Words of={i.models} any="all" /> },
      { head: "Tools", cell: (i) => <Words of={i.tools} any="none" /> },
      { head: "Together at most", cell: (i) => <Words of={limits(i)} any="no limit" /> },
      { head: "Used", live: true, cell: (i) => <Spent name={String(i.name)} /> },
      { head: "Removes", cell: (i) => <Words of={((i.mask as string[] | undefined) ?? []).map((m) => masks[m] ?? m)} any="nothing" /> },
    ]}
    fields={[
      { ...nameField, placeholder: "family" },
      descriptionField,
      { key: "users", label: "Users and groups", type: "list", only: true, any: "Anybody", options: people, help: "The firewall knows people by their devices or their sign-in" },
      { key: "sources", label: "Devices", type: "list", only: true, any: "Any device", options: names("addresses") },
      { key: "models", label: "Models", type: "list", only: true, any: "All models", options: models },
      { key: "tools", label: "Tool servers", type: "list", only: true, any: "None", options: toolServers, help: "For AI programs that use tools (MCP)" },
      { key: "budget.period", label: "The budget starts again each", type: "choice", none: "month", options: () => ["day", "week"].map((value) => ({ value })) },
      { key: "budget.dollars", label: "Most US dollars", type: "number", placeholder: "No limit", help: "For everybody in this profile together. Only models with a known price count" },
      { key: "budget.tokens", label: "Most tokens", type: "number", placeholder: "No limit", help: "Questions and answers together" },
      { key: "mask", label: "Remove from requests", type: "list", only: true, any: "Nothing", options: () => Object.entries(masks).map(([value, label]) => ({ value, label })), help: "The service gets a word such as [email 1] instead, and its answers have that too" },
      { key: "replaceKey", label: "Use the keys and models of the gateway for requests that policies send here", type: "check", more: true, help: "Otherwise each program pays with its own key and gets the model that it asks for" },
      { key: "requestsPerMinute", label: "Most requests in a minute", type: "number", placeholder: "No limit", more: true },
      { key: "tokensPerMinute", label: "Most tokens in a minute", type: "number", placeholder: "No limit", more: true },
      { key: "disabled", label: "Turn off without deleting", type: "check", more: true },
    ]}
  />
);

// ---- the gateway ----

/** What to enter in programs. */
function Programs({ config }: { config: Config }) {
  if (!useGateway().data?.enabled) return null;
  const address = `http://${window.location.hostname}:${config.aiGateway?.port ?? 4000}`;
  const lines = [
    { title: "Claude Code and others that speak to Anthropic", text: `ANTHROPIC_BASE_URL=${address}` },
    { title: "Programs that speak to OpenAI", text: `OPENAI_BASE_URL=${address}/v1` },
  ];
  return (
    <Panel title="Set up your programs">
      <div className="space-y-4 p-5 text-sm">
        <dl className="grid gap-x-8 gap-y-4 sm:grid-cols-2">
          {lines.map((l) => (
            <div key={l.title} className="min-w-0">
              <dt className="text-soft">{l.title}</dt>
              <dd className="mt-1 flex items-center gap-2 font-mono break-all">
                {l.text} <CopyButton text={l.text} />
              </dd>
            </div>
          ))}
        </dl>
        <p className="text-soft">If a program insists on a key, enter any text. The firewall knows who asks by the device. From another network, use the address of the firewall there.</p>
      </div>
    </Panel>
  );
}

/** What is still missing before somebody gets an answer. */
function Steps({ config }: { config: Config }) {
  const g = config.aiGateway;
  const steps = [
    { done: Boolean(g?.providers?.length), to: "/ai-providers", label: "Add a provider", about: "A service with your key, or a server of your own" },
    { done: Boolean(g?.models?.length), to: "/ai-models", label: "Add a model", about: "The name that programs ask for" },
    { done: Boolean(g?.profiles?.some((p) => !p.disabled)), to: "/ai-profiles", label: "Say who may use it", about: "A profile without limits lets everybody in" },
  ];
  if (steps.every((s) => s.done)) return <p className="text-sm text-soft">Questions and answers are never stored, only how much was used. The firewall downloads the prices of models from openrouter.ai and GitHub.</p>;
  return (
    <ol className="grid gap-3 sm:grid-cols-3" aria-label="What is missing">
      {steps.map((s, i) => (
        <li key={s.to} className="rounded-lg border border-line px-3.5 py-2.5 text-sm">
          <p className="flex flex-wrap items-center gap-2">
            <span className="text-soft">{i + 1}.</span> <Link to={s.to}>{s.label}</Link> {s.done && <Tag tone="good">done</Tag>}
          </p>
          <p className="mt-0.5 text-xs text-soft">{s.about}</p>
        </li>
      ))}
    </ol>
  );
}

export function Ai() {
  const draft = useDraft();
  const asked = useContext(Making);
  if (asked?.kind) return null;
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const on = Boolean(config.aiGateway?.enabled);
  return (
    <>
      <PageHead title="AI gateway" about="One address on your network for AI services. You decide who may use which models and how much, and the keys stay on the firewall. It is for programs that use an API, not for chat websites. Fast LLM Proxy does the work.">
        <GatewayState />
      </PageHead>
      <div className="mb-4 space-y-2 empty:hidden">
        <GatewayNotice />
      </div>
      <Feature
        title="AI gateway"
        part="aiGateway"
        value={on ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: "Programs speak to AI services on their own, as far as your policies allow it." },
          { value: "on", label: "On", about: "Programs with the address of the gateway get answers through it. Together with Kubernetes it needs about 650 MB of memory." },
        ]}
        modules={["platform", "ai-gateway"]}
        onChange={(c, v) => turn(c, "aiGateway", v === "on")}
      >
        {on && <Steps config={config} />}
      </Feature>
      <div className="space-y-6">
        <Section part={{ key: "aiGateway", title: "Where it is", fields: settings }} config={config} />
        <Programs config={config} />
        {on && (
          <div>
          <PolicyModes
            title="Programs that are not set up"
            about="Policies can send requests here that programs make straight to Anthropic, OpenAI, Gemini, OpenRouter, Mistral, Groq, DeepSeek or xAI. The profiles then count for them. Each program pays with its own key."
            value={(p) => p.ai ?? "none"}
            modes={[
              { value: "none", label: "Leave them" },
              { value: "gateway", label: "Through the gateway" },
              { value: "gateway-only", label: "And refuse other AI" },
            ]}
            onChange={(p, v) => {
              if (v === "none") delete p.ai;
              else p.ai = v;
            }}
          />
          {config.policies.some((p) => p.ai && !p.disabled) && (
            <Notice tone={config.decryption?.enabled ? "info" : "warn"}>
              {config.decryption?.enabled ? (
                <p>
                  The devices need the <Link to="/certificate">certificate of this firewall</Link>, because it opens these connections.
                </p>
              ) : (
                <p>
                  Turn on <Link to="/decryption">SSL inspection</Link> too, because the firewall has to open these connections.
                </p>
              )}
            </Notice>
          )}
          </div>
        )}
      </div>
    </>
  );
}
