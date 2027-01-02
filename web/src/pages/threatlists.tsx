import { useQuery } from "@tanstack/react-query";
import { Download, Pencil, Plus, RefreshCw, Trash2, Upload } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router";
import { client, type Config, take, useAction, useDraft, useEdit, useRights, useSession } from "../api";
import { useFeeds } from "../feeds";
import { Editor, ended, type Field, type Item } from "../form";
import { fromText, indicator, type Override, toCsv } from "../overrides";
import type { components } from "../schema";
import { live as onFirewall } from "../scope";
import { texts } from "../texts/threats";
import { texts as center } from "../texts/threatcenter";
import { Button, Cell, Check, Choice, Dialog, IconButton, Notice, Panel, Switch, Table, Tag, when } from "../ui";
import { names } from "./collections";

type Schemas = components["schemas"];
type Source = Schemas["ThreatSource"];
type Blocking = NonNullable<Config["threatBlocking"]>;
type Rule = NonNullable<Blocking["rules"]>[number];
type Address = Config["addresses"][number];

export const useSources = () => useQuery({ queryKey: ["threat-sources"], queryFn: () => take(client.GET("/status/threat-center/sources")), refetchInterval: 10_000, enabled: onFirewall });

const actions = { block: { label: "Block", tone: "bad" }, alert: { label: "Alert", tone: "warn" }, log: { label: "Log only", tone: "plain" } } as const;
const directions = { both: "Inbound and outbound", in: "Inbound", out: "Outbound" } as const;
const number = (n: number | undefined) => (n === undefined ? "—" : n.toLocaleString());

/** What a list does without a rule of its own is not written down. */
function setRule(t: Blocking, list: string, rule: Omit<Rule, "list">) {
  const l = (t.rules ?? []).filter((r) => r.list !== list);
  const old = t.rules?.find((r) => r.list === list);
  const own = { ...(rule.action && rule.action !== "block" && { action: rule.action }), ...(rule.direction && rule.direction !== "both" && { direction: rule.direction }), ...(rule.zones?.length && { zones: rule.zones }) };
  if (Object.keys(own).length) l.push({ ...(old?.uuid && { uuid: old.uuid }), list, ...own });
  t.rules = l;
}

const ruleFields: Field[] = [
  { key: "action", label: "Action", type: "choice", at: "Enforcement", start: () => "block", options: () => Object.entries(actions).map(([value, a]) => ({ value, label: a.label })), help: texts.action },
  { key: "direction", label: "Direction", type: "choice", at: "Enforcement", start: () => "both", options: () => Object.entries(directions).map(([value, label]) => ({ value, label })), help: texts.direction },
  { key: "zones", label: "Source zones", type: "list", only: true, any: "All zones", at: "Enforcement", options: names("zones"), help: texts.ruleZones },
];
const refresh: Field = { key: "refreshMinutes", label: "Update interval (minutes)", type: "number", placeholder: "60", at: "Download", help: texts.refreshMinutes };
const username: Field = { key: "username", label: "User name", at: "Download", help: center.username2, show: (i) => i.format !== "misp" };
const key: Field = { key: "key", label: "Key", type: "password", at: "Download", help: center.key };
const keyHeader: Field = { key: "keyHeader", label: "Key header", placeholder: "X-API-Key", at: "Download", help: center.keyHeader, show: (i) => i.format !== "misp" && !i.username };
const custom: Field[] = [
  { key: "name", label: "Name", at: "Download" },
  { key: "url", label: "Feed URL", placeholder: "https://", at: "Download", help: texts.feedUrl },
  { key: "format", label: "Format", type: "choice", none: "Detect (text, CSV, JSON)", at: "Download", options: () => [{ value: "taxii", label: "TAXII 2.1" }, { value: "misp", label: "MISP" }], help: center.format },
  username,
  key,
  keyHeader,
  refresh,
  ...ruleFields,
];

const downloads = ["url", "format", "username", "key", "keyHeader", "refreshMinutes"] as const;

/** The feeds and other lists of threat blocking, each with a switch and its own rule. */
export function FeedList() {
  const draft = useDraft();
  const sources = useSources();
  const known = useFeeds();
  const edit = useEdit();
  const { operate } = useRights();
  const update = useAction((name: string) => take(client.POST("/threat-sources/{name}/refresh", { params: { path: { name } } })));
  const [open, setOpen] = useState<Address>();
  const [adding, setAdding] = useState(false);
  if (!draft.data) return null;
  const { config, problems } = draft.data;
  const t = config.threatBlocking ?? {};
  const rows = config.addresses.filter((a) => a.type === "feed" || t.lists?.includes(a.name));
  // Networks of the address plan can be used like address objects.
  for (const name of t.lists ?? []) if (!config.addresses.some((a) => a.name === name)) rows.push({ name, type: "static" });
  const live = (name: string): Source | undefined => sources.data?.find((s) => s.kind === "addresses" && s.name === name);
  const toggle = (name: string, on: boolean) =>
    edit.mutate((c) => {
      const t = (c.threatBlocking ??= {});
      t.lists = (t.lists ?? []).filter((l) => l !== name);
      if (on) t.lists.push(name);
    });
  const save = (c: Config, a: Address, i: Item) => {
    const t = (c.threatBlocking ??= {});
    if (a.type === "feed") for (const k of downloads) (i[k] === undefined || i[k] === "" ? delete a[k] : Object.assign(a, { [k]: i[k] }));
    setRule(t, a.name, i as Omit<Rule, "list">);
  };
  const needs = (a: Address) => known.data?.find((f) => f.name === a.catalog)?.needs ?? [];
  const fieldsOf = (a: Address) => (a.type !== "feed" ? ruleFields : a.catalog ? [...needs(a).map((k): Field => (k === "key" ? key : k === "username" ? { ...username, help: center.username } : { key: "url", label: "Integration URL", placeholder: "https://", at: "Download", help: center.url })), refresh, ...ruleFields] : custom.filter((f) => f.key !== "name"));
  return (
    <Panel title="Feeds" about={texts.feeds} part="threatBlocking" actions={operate && <Button onClick={() => setAdding(true)}><Plus size={16} /> Add custom feed</Button>}>
      {(edit.error ?? update.error) && <Notice tone="bad">{(edit.error ?? update.error)?.message}</Notice>}
      <Table sorts head={["On", "Feed", "Enforcement", "Entries", "Hits, 7 days", "Last update", ""]} empty="No feeds yet. Turn on a predefined feed below, or add your own.">
        {rows.map((a) => {
          const on = t.lists?.includes(a.name) ?? false;
          const s = live(a.name);
          const rule = t.rules?.find((r) => r.list === a.name);
          const title = known.data?.find((f) => f.name === a.catalog)?.title;
          const action = actions[rule?.action ?? "block"];
          const same = s?.overlap?.filter((o) => s.entries > 0 && o.entries / s.entries >= 0.9).map((o) => o.list) ?? [];
          return (
            <tr key={a.uuid ?? a.name} className={on ? "" : "opacity-60"}>
              <Cell className="w-0" sort={on ? 0 : 1}>
                <Switch label={`Use ${a.name}`} on={on} disabled={!operate || edit.isPending} onClick={() => toggle(a.name, !on)} />
              </Cell>
              <Cell sort={title ?? a.name}>
                <span className="font-medium">{title ?? a.name}</span>
                <p className="max-w-sm text-xs break-all text-soft">{title ? a.name : (a.url ?? a.description ?? `Address object, ${a.type}`)}</p>
                {s?.hints?.map((h) => <p key={h} className="max-w-sm text-xs text-warn">{h}</p>)}
                {same.length > 0 && <p className="max-w-sm text-xs text-soft">Redundant: at least 90% is also in {same.join(", ")}</p>}
              </Cell>
              <Cell sort={action.label}>
                <Tag tone={action.tone}>{action.label}</Tag>
                <p className="mt-0.5 text-xs text-soft">{[directions[rule?.direction ?? "both"], rule?.zones?.length ? `from ${rule.zones.join(", ")}` : ""].filter(Boolean).join(", ")}</p>
              </Cell>
              <Cell sort={s?.entries ?? 0} className="tabular-nums">
                {number(s?.entries)}
                {s?.unique !== undefined && <p className="text-xs text-soft" title="Entries that no other active feed has">{number(s.unique)} unique</p>}
              </Cell>
              <Cell sort={s?.hits ?? 0} className="tabular-nums">{number(s?.hits)}</Cell>
              <Cell sort={s?.updated}>
                {s?.updated ? when(s.updated) : a.type === "feed" ? "never" : "—"}
                {s?.next && !s.error && <p className="text-xs text-soft">next {when(s.next)}</p>}
                {s?.error && <p className="max-w-xs text-xs text-bad">{s.error}</p>}
              </Cell>
              <Cell className="w-0 whitespace-nowrap">
                {operate && (
                  <span className="flex justify-end gap-1">
                    {a.type === "feed" && onFirewall && (
                      <IconButton label={`Update ${a.name} now`} disabled={update.isPending || !s} onClick={() => update.mutate(a.name)}>
                        <RefreshCw size={16} />
                      </IconButton>
                    )}
                    <IconButton label={`Edit ${a.name}`} onClick={() => setOpen(a)}>
                      <Pencil size={16} />
                    </IconButton>
                  </span>
                )}
              </Cell>
            </tr>
          );
        })}
      </Table>
      {open && (
        <Editor title={known.data?.find((f) => f.name === open.catalog)?.title ?? open.name} fields={fieldsOf(open)} initial={{ ...Object.fromEntries(downloads.map((k) => [k, open[k]])), ...t.rules?.find((r) => r.list === open.name) }} config={config} problems={problems} path={["addresses", open.name]} onClose={() => setOpen(undefined)}
          onSave={(i) => edit.mutateAsync((c) => { const a = c.addresses.find((x) => x.name === open.name); if (a) save(c, a, i); })}
          onDelete={open.type === "feed" ? () => edit.mutateAsync((c) => {
            c.addresses = c.addresses.filter((a) => a.name !== open.name);
            const t = c.threatBlocking;
            if (!t) return;
            t.lists = t.lists?.filter((l) => l !== open.name);
            t.rules = t.rules?.filter((r) => r.list !== open.name);
            // An entry for only this feed has nothing left to do.
            t.overrides = t.overrides?.filter((o) => !(o.lists?.length === 1 && o.lists[0] === open.name)).map((o) => (o.lists?.includes(open.name) ? { ...o, lists: o.lists.filter((l) => l !== open.name) } : o));
          }).then(() => setOpen(undefined)) : undefined} />
      )}
      {adding && (
        <Editor title="Add custom feed" fields={custom} initial={{ type: "feed" }} config={config} keyField="name" of="addresses" taken={config.addresses.map((a) => a.name)} onClose={() => setAdding(false)}
          onSave={(i) => edit.mutateAsync((c) => {
            const a = { name: String(i.name), type: "feed" } as Address;
            c.addresses.push(a);
            save(c, a, i);
            c.threatBlocking!.lists = [...(c.threatBlocking!.lists ?? []), a.name];
          })} />
      )}
    </Panel>
  );
}

const overrideFields: Field[] = [
  { key: "value", label: "Address, network, range or domain", placeholder: "198.51.100.0/24 or cdn.example.com", help: texts.value },
  { key: "action", label: "Action", type: "choice", start: () => "allow", options: () => [{ value: "allow", label: "Allow" }, { value: "block", label: "Block" }], help: texts.overrideAction },
  { key: "lists", label: "Only for these feeds", type: "list", only: true, any: "All feeds", show: (i) => i.action !== "block" && !/[a-z]$/i.test(String(i.value ?? "")), options: (c) => (c.threatBlocking?.lists ?? []).map((value) => ({ value })), help: texts.overrideLists },
  { key: "reason", label: "Reason", help: texts.reason },
  { key: "until", label: "Expires", type: "time", help: texts.until },
];

/** Entries that count more than any feed. */
export function Overrides() {
  const draft = useDraft();
  const edit = useEdit();
  const user = useSession().data?.username;
  const { operate } = useRights();
  const [open, setOpen] = useState<Partial<Override>>();
  const [importing, setImporting] = useState(false);
  if (!draft.data) return null;
  const { config, problems } = draft.data;
  const list = config.threatBlocking?.overrides ?? [];
  const change = (run: (l: Override[]) => Override[]) => (c: Config) => {
    const t = (c.threatBlocking ??= {});
    t.overrides = run(t.overrides ?? []);
  };
  const stamp = (): Partial<Override> => ({ added: new Date().toISOString(), ...(user && { by: user }) });
  const save = (i: Item) => {
    const o = { ...i, value: indicator(String(i.value ?? "")) ?? String(i.value ?? "").trim() } as Override;
    if (o.action === "block" || !o.lists?.length) delete o.lists;
    return edit.mutateAsync(change((l) => (open?.value ? l.map((x) => (x.value === open.value ? { ...x, ...o, lists: o.lists, until: o.until || undefined } : x)) : [...l, { ...o, ...stamp() }])));
  };
  const exported = () => {
    const url = URL.createObjectURL(new Blob([toCsv(list)], { type: "text/csv" }));
    Object.assign(document.createElement("a"), { href: url, download: "threat-overrides.csv" }).click();
    URL.revokeObjectURL(url);
  };
  return (
    <Panel title="Allowlist and blocklist" about={texts.overrides} part="threatBlocking" actions={
      <>
        {list.length > 0 && <Button onClick={exported}><Download size={16} /> Export</Button>}
        {operate && <Button onClick={() => setImporting(true)}><Upload size={16} /> Import</Button>}
        {operate && <Button onClick={() => setOpen({})}><Plus size={16} /> Add entry</Button>}
      </>
    }>
      {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
      <Table sorts head={["On", "Entry", "Action", "Feeds", "Reason", "Expires", "Added by", ""]} empty="No entries. An entry here counts more than every feed.">
        {list.map((o) => (
          <tr key={o.uuid ?? o.value} className={o.disabled || ended(o.until) ? "opacity-60" : ""}>
            <Cell className="w-0" sort={o.disabled ? 1 : 0}>
              <Switch label={`Use ${o.value}`} on={!o.disabled} disabled={!operate || edit.isPending} onClick={() => edit.mutate(change((l) => l.map((x) => (x.value === o.value ? { ...x, disabled: o.disabled ? undefined : true } : x))))} />
            </Cell>
            <Cell className="font-mono text-xs break-all" sort={o.value}>
              {o.value}
              {problems.filter((p) => p.path[0] === "threatBlocking" && p.path[1] === "overrides" && p.path[2] === o.value).map((p) => <p key={p.message} className="font-sans text-bad">{p.message}</p>)}
            </Cell>
            <Cell><Tag tone={o.action === "block" ? "bad" : "good"}>{o.action === "block" ? "Block" : "Allow"}</Tag></Cell>
            <Cell className="text-sm">{o.lists?.length ? o.lists.join(", ") : "All"}</Cell>
            <Cell className="max-w-xs text-sm break-words">{o.reason ?? "—"}</Cell>
            <Cell sort={o.until} className="text-sm">{!o.until ? "Never" : ended(o.until) ? <Tag>Expired</Tag> : when(o.until)}</Cell>
            <Cell sort={o.added} className="text-sm">
              {o.by ?? "—"}
              {o.added && <p className="text-xs text-soft">{when(o.added)}</p>}
            </Cell>
            <Cell className="w-0 whitespace-nowrap">
              {operate && (
                <span className="flex justify-end gap-1">
                  <IconButton label={`Edit ${o.value}`} onClick={() => setOpen(o)}><Pencil size={16} /></IconButton>
                  <IconButton label={`Delete ${o.value}`} onClick={() => edit.mutate(change((l) => l.filter((x) => x.value !== o.value)))}><Trash2 size={16} /></IconButton>
                </span>
              )}
            </Cell>
          </tr>
        ))}
      </Table>
      {open && <Editor title={open.value ? `Entry ${open.value}` : "Add entry"} fields={overrideFields} initial={open as Item} config={config} keyField="value" taken={list.filter((o) => o.value !== open.value).map((o) => o.value)} problems={problems} path={open.value ? ["threatBlocking", "overrides", open.value] : []} onClose={() => setOpen(undefined)} onSave={save} />}
      {importing && <Import known={list} onClose={() => setImporting(false)} onSave={(l) => edit.mutateAsync(change((old) => [...old.filter((o) => !l.some((x) => x.value === o.value)), ...l.map((o) => ({ ...stamp(), ...o }))]))} />}
    </Panel>
  );
}

function Import({ known, onSave, onClose }: { known: Override[]; onSave: (l: Override[]) => Promise<unknown>; onClose: () => void }) {
  const [text, setText] = useState("");
  const [action, setAction] = useState<Override["action"]>("block");
  const [replace, setReplace] = useState(false);
  const [error, setError] = useState("");
  const { list, skipped } = fromText(text, action);
  const twice = list.filter((o) => known.some((k) => k.value === o.value));
  const wanted = replace ? list : list.filter((o) => !twice.includes(o));
  return (
    <Dialog title="Import entries" about={texts.import} onClose={onClose}>
      <div className="space-y-4">
        {error && <Notice tone="bad">{error}</Notice>}
        <input type="file" aria-label="File" accept=".csv,.txt,text/plain,text/csv" className="block text-sm" onChange={async (e) => setText((await e.target.files?.[0]?.text()) ?? "")} />
        <textarea aria-label="Entries" className="field h-44 font-mono text-xs" placeholder={"198.51.100.7 # reason\n203.0.113.0/24\nads.example.com"} value={text} onChange={(e) => setText(e.target.value)} />
        <Choice label="Action" value={action} options={[{ value: "block", label: "Block" }, { value: "allow", label: "Allow" }]} onChange={setAction} />
        {twice.length > 0 && <Check checked={replace} onChange={(e) => setReplace(e.target.checked)}>Replace {twice.length.toLocaleString()} existing entries</Check>}
        {text && (
          <p className="text-sm text-soft">
            {wanted.length.toLocaleString()} entries to import{skipped.length > 0 && `, ${skipped.length.toLocaleString()} lines skipped, such as "${skipped[0]?.slice(0, 60)}"`}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" disabled={!wanted.length} onClick={() => onSave(wanted).then(onClose, (e: Error) => setError(e.message))}>Import to draft</Button>
        </div>
      </div>
    </Dialog>
  );
}

const verdicts = { allowed: { label: "Allowed", tone: "good" }, blocked: { label: "Blocked", tone: "bad" }, logged: { label: "Logged only", tone: "warn" }, clear: { label: "Not listed", tone: "plain" } } as const;
const kinds = { signatures: "Intrusion prevention", addresses: "Threat blocking", domains: "DNS filtering" } as const;

/** Finds the lists that have an address, domain or file, and decides about it. */
export function Lookup() {
  const [query, setQuery] = useSearchParams();
  const asked = query.get("lookup") ?? "";
  const [text, setText] = useState(asked);
  const [reason, setReason] = useState("");
  const [days, setDays] = useState("");
  const { operate } = useRights();
  const s = useQuery({ queryKey: ["threat-lookup", asked], queryFn: () => take(client.GET("/threat-lookup", { params: { query: { value: asked } } })), enabled: onFirewall && asked !== "", retry: false });
  const decide = useAction((body: Schemas["ThreatDecision"]) => take(client.POST("/threat-decisions", { body })));
  const r = asked ? s.data : undefined;
  const search = () => {
    decide.reset();
    setQuery((q) => (text.trim() ? q.set("lookup", text.trim()) : q.delete("lookup"), q), { replace: true });
  };
  const about = r?.kind === "domain" ? "domain" : r?.kind === "hash" ? undefined : "address";
  const run = (action: "allow" | "block", lists?: string[]) => r && about && decide.mutate({ action, about, value: r.value, ...(lists && { lists }), ...(reason.trim() && { reason: reason.trim() }), ...(Number(days) > 0 && { days: Number(days) }) });
  return (
    <Panel title="Indicator lookup" about={texts.lookup}>
      <form className="flex flex-wrap items-center gap-2 px-4 py-2.5" onSubmit={(e) => (e.preventDefault(), search())}>
        <input type="search" aria-label="Indicator" className="field max-w-md flex-1" placeholder="IP address, network, domain, URL or file hash" value={text} onChange={(e) => setText(e.target.value)} />
        <Button type="submit" look="main" disabled={!text.trim() || s.isFetching}>Look up</Button>
      </form>
      {asked && s.error && <Notice tone="bad">{s.error.message}</Notice>}
      {asked && s.isPending && <p className="border-t border-line px-4 py-3 text-sm text-soft">Searching…</p>}
      {r && (
        <div className="border-t border-line">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
            <span className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-sm font-medium break-all">{r.value}</span>
              <Tag tone={verdicts[r.verdict].tone}>{verdicts[r.verdict].label}</Tag>
              <span className="text-sm text-soft">{[r.by && `by ${r.by}`, r.country, `${r.searched} lists searched`].filter(Boolean).join(", ")}</span>
            </span>
            {operate && about && (
              <span className="ml-auto flex flex-wrap items-center gap-2">
                <input aria-label="Reason" className="field w-44" placeholder="Reason" maxLength={200} value={reason} onChange={(e) => setReason(e.target.value)} />
                <input aria-label="Days until it expires" type="number" min={1} max={3650} className="field w-28" placeholder="Days" value={days} onChange={(e) => setDays(e.target.value)} />
                <Button disabled={decide.isPending} onClick={() => run("allow")}>Allow</Button>
                <Button disabled={decide.isPending} onClick={() => run("block")}>Block</Button>
              </span>
            )}
          </div>
          {decide.error && <Notice tone="bad">{decide.error.message}</Notice>}
          {decide.data && <Notice tone="good">{decide.data.text}.</Notice>}
          {r.override && <p className="px-4 pb-3 text-sm text-soft">{[`Entry ${r.override.value}: ${r.override.action}`, r.override.reason, r.override.until && `expires ${when(r.override.until)}`, r.override.by && `added by ${r.override.by}`].filter(Boolean).join(", ")}</p>}
          <Table filtered head={["Feed", "Used by", "Matching entry", "Listed since", "Action", ""]} empty="None of the lists has it.">
            {r.matches.map((m, i) => (
              <tr key={`${m.kind} ${m.list} ${m.signature ?? m.entry} ${i}`}>
                <Cell className="font-medium">{m.title ?? m.list}{m.category && <p className="text-xs font-normal text-soft">{m.category}</p>}</Cell>
                <Cell className="text-sm">{kinds[m.kind]}</Cell>
                <Cell className="text-sm break-all">{m.signature && <span className="font-mono text-xs">{m.signature} </span>}{m.entry}</Cell>
                <Cell className="text-sm">{m.since ? when(m.since) : m.kind === "addresses" ? "first download" : "—"}</Cell>
                <Cell>{m.used && m.action ? <Tag tone={m.action === "block" ? "bad" : m.action === "allow" ? "good" : "warn"}>{m.action}</Tag> : <Tag>not in use</Tag>}</Cell>
                <Cell className="w-0 whitespace-nowrap">
                  {operate && m.used && m.kind === "addresses" && about === "address" && <Button disabled={decide.isPending} onClick={() => run("allow", [m.list])}>Allow for this feed</Button>}
                  {operate && m.used && m.signature && m.action !== "allow" && <Button disabled={decide.isPending} onClick={() => decide.mutate({ action: "allow", about: "signature", value: m.signature! })}>Suppress</Button>}
                </Cell>
              </tr>
            ))}
          </Table>
          {r.hits.length > 0 && (
            <ul className="border-t border-line px-4 py-3 text-sm">
              {r.hits.slice(0, 5).map((h) => (
                <li key={h.id} className="flex flex-wrap gap-x-3 py-0.5">
                  <span className="text-soft tabular-nums">{when(h.time)}</span> {h.title} <span className="text-soft">{[h.deviceName ?? h.device, h.remote].filter(Boolean).join(" · ")}</span>
                </li>
              ))}
            </ul>
          )}
          {r.notes?.map((n) => <p key={n} className="border-t border-line px-4 py-2 text-xs text-soft">{n}</p>)}
        </div>
      )}
    </Panel>
  );
}
