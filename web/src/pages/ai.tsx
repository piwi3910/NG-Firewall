import { useQuery } from "@tanstack/react-query";
import { Pencil, Plus, Trash2 } from "lucide-react";
import { useContext, useState } from "react";
import { createPortal } from "react-dom";
import { Link } from "react-router";
import { type Config, client, samePath, take, useDraft, useEdit, useRename, useRights } from "../api";
import { type Column, Handle, Removal, Uses, Words } from "../collection";
import { Feature, PolicyModes, turn } from "../feature";
import { Editor, type Field, type Item } from "../form";
import { Making, making } from "../making";
import { people } from "../objects";
import { live as onFirewall, scope } from "../scope";
import { Button, Cell, IconButton, Notice, PageHead, Panel, Table, Tag } from "../ui";
import { descriptionField, nameField, names } from "./collections";
import { mono } from "./live";
import { Section } from "./system";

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

const providers = making((c) => (c.aiGateway?.providers ?? []).map((x) => ({ value: x.name })), "aiGateway.providers");
const models = making((c) => (c.aiGateway?.models ?? []).map((x) => ({ value: x.name })), "aiGateway.models");

const described = (i: Item) => (
  <>
    <span className="font-medium break-words">{String(i.name)}</span> {i.disabled ? <Tag>off</Tag> : null}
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

type List = {
  key: "providers" | "models" | "profiles";
  title: string;
  about: string;
  noun: string;
  empty: string;
  ordered?: boolean;
  columns: Column[];
  fields: Field[];
  /** The form has other fields than the entry. */
  convert?: { in: (i: Item) => Item; out: (i: Item) => Item };
};

const lists: List[] = [
  {
    key: "providers",
    title: "Providers",
    about: "Services that answer, each with the key of your account there. Programs on your network never see these keys",
    noun: "provider",
    empty: "No providers. Add the service where you have an account, or a server of your own such as Ollama.",
    columns: [
      { head: "Name", cell: described },
      { head: "Service", cell: (i) => (i.type === "other" ? mono(i.address) : services[String(i.type)]) },
    ],
    fields: [
      { ...nameField, placeholder: "anthropic" },
      descriptionField,
      { key: "type", label: "Service", type: "choice", options: () => Object.entries(services).map(([value, label]) => ({ value, label })), help: "Another one must understand the OpenAI format, as Ollama and vLLM do" },
      { key: "address", label: "Address", placeholder: "http://192.168.1.20:11434/v1", show: (i) => i.type === "other" },
      { key: "key", label: "API key", help: "You make it on the website of the service. It is not shown again after saving. A server of your own often needs none" },
    ],
  },
  {
    key: "models",
    title: "Models",
    about: "Names that programs can ask for, and who answers",
    noun: "model",
    empty: "No models. Add the ones that programs may ask for.",
    columns: [
      { head: "Name", cell: described },
      { head: "Answered by", cell: (i) => <Words of={i.targets} any="nobody" /> },
    ],
    fields: [
      { key: "name", label: "Name", placeholder: "claude-sonnet-5-6", help: "What programs ask for. This can be the real name of a model, or your own, such as fast" },
      descriptionField,
      {
        key: "targets",
        label: "Answered by",
        type: "items",
        fields: [
          { key: "provider", label: "Provider", type: "choice", options: providers },
          { key: "model", label: "Its name there", placeholder: "claude-sonnet-5-6" },
        ],
        help: "The next one is used when the one before it fails",
      },
    ],
    convert: {
      in: (i) => ({
        ...i,
        targets: ((i.targets as string[] | undefined) ?? []).map((t) => {
          const at = t.indexOf("/");
          return at < 0 ? { provider: "", model: t } : { provider: t.slice(0, at), model: t.slice(at + 1) };
        }),
      }),
      out: (i) => ({
        ...i,
        targets: ((i.targets as { provider?: string; model?: string }[] | undefined) ?? [])
          .filter((t) => t.provider || t.model)
          .map((t) => `${t.provider ?? ""}/${(t.model || String(i.name ?? "")).trim()}`),
      }),
    },
  },
  {
    key: "profiles",
    title: "Who may use it",
    about: "The first profile that fits decides. Without one that fits, the gateway refuses",
    noun: "profile",
    empty: "No profiles, so nobody can use the gateway yet.",
    ordered: true,
    columns: [
      { head: "Name", cell: described },
      { head: "Who", cell: (i) => <Words of={i.users} any="anybody" /> },
      { head: "Devices", cell: (i) => <Words of={i.sources} any="any" /> },
      { head: "Models", cell: (i) => <Words of={i.models} any="all" /> },
      { head: "Together at most", cell: (i) => <Words of={limits(i)} any="no limit" /> },
    ],
    fields: [
      { ...nameField, placeholder: "family" },
      descriptionField,
      { key: "users", label: "Users and groups", type: "list", only: true, any: "Anybody", options: people, help: "The firewall knows people by their devices or their sign-in" },
      { key: "sources", label: "Devices", type: "list", only: true, any: "Any device", options: names("addresses") },
      { key: "models", label: "Models", type: "list", only: true, any: "All models", options: models },
      { key: "budget.period", label: "The budget starts again each", type: "choice", none: "month", options: () => ["day", "week"].map((value) => ({ value })) },
      { key: "budget.dollars", label: "Most US dollars", type: "number", placeholder: "No limit", help: "For everybody in this profile together. Only models with a known price count" },
      { key: "budget.tokens", label: "Most tokens", type: "number", placeholder: "No limit", help: "Questions and answers together" },
      { key: "mask", label: "Remove from requests", type: "list", only: true, any: "Nothing", options: () => Object.entries(masks).map(([value, label]) => ({ value, label })), help: "The service gets a word such as [email 1] instead, and its answers have that too" },
      { key: "replaceKey", label: "Use the keys and models of the gateway for requests that policies send here", type: "check", more: true, help: "Otherwise each program pays with its own key and gets the model that it asks for" },
      { key: "requestsPerMinute", label: "Most requests in a minute", type: "number", placeholder: "No limit", more: true },
      { key: "tokensPerMinute", label: "Most tokens in a minute", type: "number", placeholder: "No limit", more: true },
      { key: "disabled", label: "Turn off without deleting", type: "check", more: true },
    ],
  },
];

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

type Open = { list: List; item: Item; old?: string };

/** What to enter in programs, and how the gateway is doing. */
function Live({ config }: { config: Config }) {
  const s = useQuery({ queryKey: ["ai-gateway"], queryFn: () => take(client.GET("/status/ai-gateway")), refetchInterval: 5000 });
  if (s.error) return <Notice tone="bad">{s.error.message}</Notice>;
  if (!s.data?.enabled) return null;
  const address = `http://${window.location.hostname}:${config.aiGateway?.port ?? 4000}`;
  return (
    <>
      <Panel title="Set up your programs">
        <div className="space-y-4 p-5 text-sm">
          <p className="flex flex-wrap items-center gap-2">
            <Tag tone={s.data.working ? "good" : s.data.error ? "bad" : "warn"}>{s.data.working ? "working" : s.data.error ? "not working" : "starting"}</Tag>
            {s.data.working && s.data.settled === false && <Tag tone="warn">taking over new settings</Tag>}
          </p>
          {s.data.error && <Notice tone={s.data.working ? "warn" : "bad"}>{s.data.error}</Notice>}
          <dl className="grid gap-x-8 gap-y-4 sm:grid-cols-2">
            <div className="min-w-0">
              <dt className="text-soft">Claude Code and others that speak to Anthropic</dt>
              <dd className="mt-1 font-mono break-all">ANTHROPIC_BASE_URL={address}</dd>
            </div>
            <div className="min-w-0">
              <dt className="text-soft">Programs that speak to OpenAI</dt>
              <dd className="mt-1 font-mono break-all">OPENAI_BASE_URL={address}/v1</dd>
            </div>
          </dl>
          <p className="text-soft">If a program insists on a key, enter any text. The firewall knows who asks by the device. From another network, use the address of the firewall there.</p>
        </div>
      </Panel>
      <Panel title="Usage">
        {s.data.screens ? (
          <iframe src="/ai-gateway/?embed=usage" title="Usage of the AI gateway" className="block h-[max(40rem,calc(100dvh-12rem))] w-full" />
        ) : (
          <p className="px-5 py-12 text-center text-sm text-soft">Loading…</p>
        )}
      </Panel>
    </>
  );
}

export function Ai() {
  const draft = useDraft();
  const edit = useEdit();
  const rename = useRename();
  const { operate } = useRights();
  const asked = useContext(Making);
  // Another dialog asks for the one of an entry.
  const [open, setOpen] = useState<Open | null>(() => {
    const list = asked?.at && lists.find((l) => l.key === asked.at![0]);
    const item = list && ((draft.data?.config.aiGateway?.[list.key] ?? []) as unknown as Item[]).find((x) => x.name === asked.at![1]);
    return item ? { list, item, old: asked.at![1] } : null;
  });
  const [leaving, setLeaving] = useState<{ list: List; name: string } | null>(null);
  const [said, setSaid] = useState("");
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config, problems } = draft.data;
  const itemsOf = (list: List) => (config.aiGateway?.[list.key] ?? []) as unknown as Item[];
  const change = (list: List, f: (l: Item[]) => Item[]) =>
    edit.mutateAsync((c) => {
      const l = f([...((c.aiGateway?.[list.key] ?? []) as unknown as Item[])]);
      c.aiGateway = { ...c.aiGateway, [list.key]: l.length ? l : undefined } as Config["aiGateway"];
    });
  const form = (list: List, item: Item) => list.convert?.in(item) ?? item;
  const entry = (list: List, item: Item) => {
    const out = { ...(list.convert?.out(item) ?? item) };
    for (const k of Object.keys(out)) if (out[k] === "" || out[k] === undefined || (Array.isArray(out[k]) && !(out[k] as unknown[]).length)) delete out[k];
    return out;
  };
  const fresh = (list: List): Item => (list.key === "providers" ? { name: "", type: "anthropic" } : list.key === "models" ? { name: "", targets: ["/"] } : { name: "" });

  // A menu of another page asks for a new entry.
  const wanted = asked && !asked.at && lists.find((l) => `aiGateway.${l.key}` === asked.kind);
  if (asked && !asked.at)
    return wanted
      ? createPortal(
          <Editor
            title={`Add ${wanted.noun}`}
            fields={wanted.fields}
            initial={form(wanted, fresh(wanted))}
            config={config}
            keyField="name"
            taken={itemsOf(wanted).map((x) => String(x.name))}
            onClose={() => asked.onDone()}
            onSave={async (item) => {
              await change(wanted, (l) => [...l, entry(wanted, item)]);
              asked.onDone(String(item.name));
            }}
          />,
          document.body,
        )
      : null;

  const save = async (item: Item) => {
    const { list, old } = open as Open;
    const made = entry(list, item);
    await change(list, (l) => {
      const i = l.findIndex((x) => x.name === old);
      if (i < 0) l.push(made);
      else l[i] = { ...made, name: old };
      return l;
    });
    if (old !== undefined && made.name !== old) await rename.mutateAsync({ collection: `aiGateway.${list.key}`, from: old, to: String(made.name) });
  };
  const move = (list: List, from: number, to: number) => {
    setSaid(`${String(itemsOf(list)[from]?.name)} is now ${to + 1} of ${itemsOf(list).length}`);
    void change(list, (l) => (l.splice(to, 0, ...l.splice(from, 1)), l)).catch(() => {}); // the page shows why
  };
  const wrong = (path: string[]) =>
    problems
      .filter((p) => (path.length > 1 ? samePath(p.path, ["aiGateway", ...path]) : p.path.length === 2 && p.path[0] === "aiGateway" && p.path[1] === path[0]))
      .map((p) => (
        <p key={p.path.join("/") + p.message} className="mt-1 max-w-sm text-xs text-bad">
          {p.message}
        </p>
      ));
  const on = Boolean(config.aiGateway?.enabled);
  const dialogs = (
    <>
      {open && (
        <Editor
          title={open.old === undefined ? `Add ${open.list.noun}` : `Edit ${open.list.noun} ${open.old}`}
          fields={open.list.fields}
          initial={form(open.list, open.item)}
          config={config}
          problems={problems}
          path={open.old === undefined ? [] : ["aiGateway", open.list.key, open.old]}
          keyField="name"
          taken={itemsOf(open.list).map((x) => String(x.name)).filter((k) => k !== open.old)}
          onClose={() => (asked ? asked.onDone() : setOpen(null))}
          onDelete={asked ? () => setLeaving({ list: open.list, name: open.old! }) : undefined}
          onSave={save}
        >
          {open.old !== undefined && <Uses collection={`aiGateway.${open.list.key}`} name={open.old} />}
        </Editor>
      )}
      {leaving && (
        <Removal
          collection={`aiGateway.${leaving.list.key}`}
          name={leaving.name}
          noun={leaving.list.noun}
          onClose={() => setLeaving(null)}
          onReplaced={() => asked?.onDone()}
          onRemove={() => change(leaving.list, (l) => l.filter((x) => x.name !== leaving.name)).then(() => asked?.onDone())}
        />
      )}
    </>
  );
  if (asked) return createPortal(dialogs, document.body);
  return (
    <>
      <PageHead title="AI gateway" about="One address on your network for AI services. You decide who may use which models and how much, and the keys stay on the firewall. It is for programs that use an API, not for chat websites." />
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
        {on && <p className="text-sm text-soft">Questions and answers are never stored, only how much was used. The firewall downloads the prices of models from openrouter.ai and GitHub.</p>}
      </Feature>
      <div className="space-y-6">
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        <Section part={{ key: "aiGateway", title: "Where it is", fields: settings }} config={config} look="plain" />
        {lists.map((list) => {
          const items = itemsOf(list);
          return (
            <Panel key={list.key}>
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4">
                <div className="min-w-0">
                  <h2 className="font-semibold">{list.title}</h2>
                  <p className="text-sm text-soft">{list.about}</p>
                  {wrong([list.key])}
                </div>
                {operate && (
                  <Button onClick={() => setOpen({ list, item: fresh(list) })}>
                    <Plus size={16} /> Add {list.noun}
                  </Button>
                )}
              </div>
              <Table head={[...(list.ordered ? ["Order"] : []), ...list.columns.map((c) => c.head), ""]} empty={list.empty}>
                {items.map((item, n) => {
                  const key = String(item.name);
                  return (
                    <tr key={key} data-order={n} className={item.disabled ? "opacity-55" : ""}>
                      {list.ordered && (
                        <Cell className="w-0 pr-0!">
                          <span className="flex items-center gap-1">
                            {operate && items.length > 1 && <Handle name={key} at={n} of={items.map((_, i) => i)} busy={edit.isPending} onMove={(to) => move(list, n, to)} />}
                            <span className="text-xs text-soft tabular-nums">{n + 1}</span>
                          </span>
                        </Cell>
                      )}
                      {list.columns.map((c, i) => (
                        <Cell key={c.head}>
                          {c.cell(item, config)}
                          {i === 0 && wrong([list.key, key])}
                        </Cell>
                      ))}
                      <Cell className="w-0 py-1">
                        <div className={operate ? "flex justify-end" : "hidden"}>
                          <IconButton label={`Edit ${key}`} onClick={() => setOpen({ list, item, old: key })}>
                            <Pencil size={16} />
                          </IconButton>
                          <IconButton label={`Delete ${key}`} disabled={edit.isPending} onClick={() => setLeaving({ list, name: key })}>
                            <Trash2 size={16} />
                          </IconButton>
                        </div>
                      </Cell>
                    </tr>
                  );
                })}
              </Table>
            </Panel>
          );
        })}
        {on && (
          <div>
            <PolicyModes
              title="Programs that are not set up"
              about="Policies can send requests here that programs make straight to Anthropic, OpenAI, Gemini, OpenRouter, Mistral, Groq, DeepSeek or xAI. The profiles above then count for them. Each program pays with its own key."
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
        <p role="status" className="sr-only">
          {said}
        </p>
        {onFirewall && scope.kind === "own" && <Live config={config} />}
      </div>
      {dialogs}
    </>
  );
}
