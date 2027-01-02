import { useQuery } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { useState } from "react";
import { client, type Config, take, useAction, useDraft, useRights, useSession } from "../api";
import { type Field, Input, type Item } from "../form";
import { Lines } from "../lines";
import { fixedObjects } from "../objects";
import type { components } from "../schema";
import { Button, Cell, CopyButton, Dialog, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { roles } from "./access";
import { Section } from "./system";

type Schemas = components["schemas"];
type Key = Schemas["TokenStatus"] & { user: string };
type Sections = Schemas["ApiStatus"]["sections"];

export const useApi = () => useQuery({ queryKey: ["api"], queryFn: () => take(client.GET("/status/api")), refetchInterval: 10000 });

/** What limits a key, for the dialogs here and for the consent of an AI agent. */
export const limits = (sections: Sections): Field[] => [
  { key: "description", label: "Description", placeholder: "What uses it" },
  { key: "role", label: "Role", type: "choice", none: "That of the user", options: () => roles, help: "Upper limit for the key. It never gets more rights than its user has. Empty means the role of the user" },
  { key: "days", label: "Expires after (days)", type: "number", placeholder: "Never", help: { text: "The key is refused with status 401 afterwards, 3650 days at most. Empty means it never expires. An alert comes a week before, and Rotate issues a new secret under the same name", doc: "api-access#change-rotate-or-withdraw-a-key" } },
  { key: "approval", label: "Changes need approval", type: "check", help: { text: "Commits with this key are refused with status 403. It creates change requests instead, which an operator or administrator commits or rejects. Recommended for AI agents, because logs and device names can contain injected prompts", doc: "api-access#change-requests" } },
  { key: "sections", label: "Limit to sections", type: "list", only: true, any: "All sections", options: () => sections.map((s) => ({ value: s.name, label: s.word })), help: "Sections of the configuration that the key may change, such as policies and addresses. Read access is not limited. A key with sections has no operational rights: no service restarts, updates or user management. Empty means all sections" },
  { key: "sources", label: "Source addresses", type: "list", any: "Any address", options: fixedObjects, help: "IPv4 or IPv6 addresses, CIDR networks or address objects, such as 192.168.1.20 or 10.0.20.0/24. Requests from other addresses get status 403 and raise the alert api-key. Empty means any source" },
  { key: "requestsPerMinute", label: "Rate limit (requests per minute)", type: "number", placeholder: "No limit", help: "Requests above this limit get status 429, 100000 at most. Empty means no limit" },
];

/** The same as the API takes it. */
export function limitsOf(item: Item) {
  const text = (k: string) => (item[k] as string | undefined)?.trim() || undefined;
  const list = (k: string) => ((item[k] as string[] | undefined)?.length ? (item[k] as string[]) : undefined);
  return {
    description: text("description"),
    role: text("role") as Schemas["Role"] | undefined,
    approval: Boolean(item.approval) || undefined,
    sections: list("sections"),
    sources: list("sources"),
    requestsPerMinute: (item.requestsPerMinute as number | undefined) || undefined,
  };
}

/** What a new key starts with. An agent that is misled should not be able to change anything by itself. */
export const careful: Item = { approval: true, days: 90, requestsPerMinute: 300 };

const Secret = ({ token, onClose }: { token: string; onClose: () => void }) => (
  <Dialog title="Copy the API key" onClose={onClose}>
    <div className="space-y-4">
      <Notice tone="good">It is not shown again. The firewall keeps only its hash.</Notice>
      <div className="flex items-center gap-2">
        <code data-private className="min-w-0 flex-1 rounded-md bg-raised p-3 break-all">{token}</code>
        <CopyButton text={token} />
      </div>
      <pre className="overflow-x-auto rounded-md bg-raised p-3 text-xs">{`curl -H "Authorization: Bearer $KEY" https://${location.host}/api/v1/status`}</pre>
      <div className="flex justify-end">
        <Button look="main" onClick={onClose}>Done</Button>
      </div>
    </div>
  </Dialog>
);

function Form({ title, fields, start, config, save, label, error, busy, onClose, children }: { title: string; fields: Field[]; start: Item; config: Config; save: (item: Item) => void; label: string; error?: string; busy: boolean; onClose: () => void; children?: React.ReactNode }) {
  const [item, setItem] = useState(start);
  return (
    <Dialog title={title} wide={fields.length > 4} onClose={onClose}>
      <form
        className="@container space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          (document.activeElement as HTMLElement | null)?.blur();
          setItem((now) => (save(now), now));
        }}
      >
        {error && <Notice tone="bad">{error}</Notice>}
        <Lines fields={fields}>{(f) => <Input key={f.key} field={f} item={item} config={config} onChange={(v) => setItem((i) => ({ ...i, [f.key]: v }))} />}</Lines>
        <div className="flex flex-wrap justify-end gap-2 border-t border-line pt-4">
          {children}
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit" disabled={busy}>{label}</Button>
        </div>
      </form>
    </Dialog>
  );
}

function Add({ users, mine, sections, config, done, onClose }: { users: string[]; mine: string; sections: Sections; config: Config; done: (token: string) => void; onClose: () => void }) {
  const make = useAction((item: Item) =>
    take(client.POST("/users/{name}/tokens", { params: { path: { name: String(item.user) } }, body: { name: String(item.name ?? "").trim(), days: (item.days as number | undefined) || undefined, ...limitsOf(item) } })),
  );
  const fields: Field[] = [
    { key: "name", label: "Name", placeholder: "terraform", help: "Letters, digits, dots and dashes. The audit log shows it with each action" },
    ...(users.length > 1 ? [{ key: "user", label: "User", type: "choice", options: () => users.map((value) => ({ value })), help: "The key acts as this user. A user of its own for each program keeps the audit log unambiguous" } as Field] : []),
    ...limits(sections),
  ];
  return <Form title="New API key" label="Create API key" fields={fields} start={{ ...careful, user: users.includes(mine) ? mine : users[0] }} config={config} busy={make.isPending} error={make.error?.message} onClose={onClose} save={(item) => make.mutate(item, { onSuccess: (t) => done(t.token) })} />;
}

function Edit({ of, sections, config, done, onClose }: { of: Key; sections: Sections; config: Config; done: (token: string) => void; onClose: () => void }) {
  const [rotating, setRotating] = useState(false);
  const path = { name: of.user, token: of.name };
  const save = useAction((item: Item) =>
    take(client.PUT("/users/{name}/tokens/{token}", { params: { path }, body: { ...limitsOf(item), disabled: Boolean(item.disabled) || undefined, expires: (item.expires as string | undefined) || undefined } })),
  );
  const drop = useAction(() => take(client.DELETE("/users/{name}/tokens/{token}", { params: { path } })));
  const rotate = useAction((hours: number) => take(client.POST("/users/{name}/tokens/{token}/rotate", { params: { path }, body: { graceHours: hours } })));
  if (rotating)
    return (
      <Form
        title={`Rotate ${of.name}`}
        label="Rotate"
        fields={[{ key: "hours", label: "Old secret stays valid for (hours)", type: "number", placeholder: "0", help: "Time to put the new one in place, 168 at most" }]}
        start={{ hours: 24 }}
        config={config}
        busy={rotate.isPending}
        error={rotate.error?.message}
        onClose={onClose}
        save={(i) => rotate.mutate(Number(i.hours ?? 0), { onSuccess: (t) => done(t.token) })}
      />
    );
  const fields: Field[] = [...limits(sections).filter((f) => f.key !== "days"), { key: "expires", label: "Expires", type: "time", help: "Empty means never" }, { key: "disabled", label: "Disabled", type: "check" }];
  return (
    <Form title={`API key ${of.name} of ${of.user}`} label="Save" fields={fields} start={{ ...of }} config={config} busy={save.isPending || drop.isPending} error={(save.error ?? drop.error)?.message} onClose={onClose} save={(i) => save.mutate(i, { onSuccess: onClose })}>
      <Button look="danger" disabled={drop.isPending} onClick={() => drop.mutate(undefined, { onSuccess: onClose })}>Delete</Button>
      {!of.client && <Button className="mr-auto" onClick={() => setRotating(true)}>Rotate</Button>}
    </Form>
  );
}

/** The keys of one user, or of all that the reader may see. */
export function Keys({ user }: { user?: string }) {
  const session = useSession().data;
  const all = useQuery({ queryKey: ["users"], queryFn: () => take(client.GET("/users")) });
  const { data } = useDraft();
  const sections = useApi().data?.sections ?? [];
  const [open, setOpen] = useState<Key | "new" | null>(null);
  const [secret, setSecret] = useState("");
  const users = (all.data ?? []).filter((u) => !user || u.name === user);
  const keys: Key[] = users.flatMap((u) => u.tokens.map((t) => ({ ...t, user: u.name })));
  const config = data?.config ?? ({} as Config);
  const done = (t: string) => (setOpen(null), setSecret(t));
  const state = (k: Key) => {
    if (k.disabled) return <Tag>disabled</Tag>;
    if (!k.expires) return <Tag tone="warn">never expires</Tag>;
    const left = new Date(k.expires).getTime() - Date.now();
    return left <= 0 ? <Tag tone="bad">expired</Tag> : <Tag tone={left < 7 * 864e5 ? "warn" : "good"}>until {when(k.expires)}</Tag>;
  };
  return (
    <Panel title="API keys" actions={<Button look={user ? "plain" : "main"} disabled={!users.length} onClick={() => setOpen("new")}><Plus size={16} /> New API key</Button>}>
      {all.error && <div className="p-4"><Notice tone="bad">{all.error.message}</Notice></div>}
      <Table sorts head={["Name", ...(user ? [] : ["User"]), "Role", "Changes", "Source addresses", "State", "Last used", "Requests"]} empty="No API keys.">
        {keys.map((k) => (
          <tr key={`${k.user}/${k.name}`}>
            <Cell>
              <button className="text-left font-medium text-link" onClick={() => setOpen(k)}>{k.name}</button>
              {k.client && <> <Tag>OAuth</Tag></>}
              {k.description && <div className="text-xs text-soft">{k.description}</div>}
            </Cell>
            {!user && <Cell>{k.user}</Cell>}
            <Cell>{k.role ?? "as the user"}</Cell>
            <Cell>
              {k.approval ? <Tag>need approval</Tag> : "direct"}
              {k.sections?.length ? <div className="text-xs text-soft">{k.sections.map((s) => sections.find((x) => x.name === s)?.word ?? s).join(", ")}</div> : null}
            </Cell>
            <Cell>{k.sources?.join(", ") || "any"}</Cell>
            <Cell sort={k.expires ?? "9"}>{state(k)}</Cell>
            <Cell sort={k.lastUsed ?? ""}>{k.lastUsed ? <>{when(k.lastUsed)}{k.lastAddress && <div className="font-mono text-xs text-soft">{k.lastAddress}</div>}</> : "—"}</Cell>
            <Cell sort={k.requests ?? 0}>{(k.requests ?? 0).toLocaleString()}</Cell>
          </tr>
        ))}
      </Table>
      {open === "new" && <Add users={users.map((u) => u.name)} mine={session?.username ?? ""} sections={sections} config={config} done={done} onClose={() => setOpen(null)} />}
      {open && open !== "new" && <Edit of={open} sections={sections} config={config} done={done} onClose={() => setOpen(null)} />}
      {secret && <Secret token={secret} onClose={() => setSecret("")} />}
    </Panel>
  );
}

function Access({ config }: { config: Config }) {
  const s = useApi().data;
  const address = `https://${location.host}`;
  const rows: [string, React.ReactNode, React.ReactNode][] = [
    ["REST API", <Tag key="t" tone="good">on</Tag>, <code key="c">{address}/api/v1</code>],
    ["MCP server", <Tag key="t" tone={s?.mcp ? "good" : "plain"}>{s?.mcp ? "on" : "off"}</Tag>, s?.mcp ? <code key="c">{address}{s.mcpPath}</code> : "—"],
  ];
  return (
    <>
      <Section
        look="plain"
        part={{
          key: "api",
          title: "Settings",
          fields: [
            { key: "mcp", label: "MCP server for AI agents", type: "check", help: { text: "Model Context Protocol (MCP) 2026-07-28 over Streamable HTTP at /mcp. Clients authenticate with an API key or OAuth 2.1 with PKCE. The role and limits of the key apply to every tool. Off by default", doc: "api-access#ai-agents-with-mcp" } },
          ],
        }}
        config={config}
      />
      <Panel title="Endpoints">
        <Table head={["Endpoint", "State", "Address"]} empty="">
          {rows.map(([name, state, at]) => <tr key={name}><Cell>{name}</Cell><Cell>{state}</Cell><Cell>{at}</Cell></tr>)}
        </Table>
        {!!s?.zones?.length && <p className="border-t border-line px-4 py-3 text-sm">API only, without web interface: {s.zones.join(", ")}</p>}
      </Panel>
    </>
  );
}

export function ApiKeys() {
  const { manage } = useRights();
  const { data } = useDraft();
  return (
    <>
      <PageHead title="API keys" />
      <div className="space-y-4">
        <Keys />
        {manage && data && <Access config={data.config} />}
      </div>
    </>
  );
}
