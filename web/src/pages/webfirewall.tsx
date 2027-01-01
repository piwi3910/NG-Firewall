import { useQuery } from "@tanstack/react-query";
import { useContext, useState } from "react";
import { Link } from "react-router";
import { client, type Config, type Event, take, useDraft, useEdit, useRights } from "../api";
import { CollectionPage, Words } from "../collection";
import { Editor, type Field, type Item } from "../form";
import { Button, Cell, Choice, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { Making } from "../making";
import { descriptionField, nameColumn, nameField, offField } from "./collections";
import { Section } from "./system";
import { sentTo } from "../policy";
import { live as onFirewall } from "../scope";

type Finding = NonNullable<Event["findings"]>[number];

export const applications = { nextcloud: "Nextcloud", wordpress: "WordPress" };

export const exceptionFields: Field[] = [
  { key: "name", label: "Name" },
  { key: "rule", label: "Rule", type: "number", placeholder: "Every rule" },
  { key: "field", label: "Field", placeholder: "Every field" },
  { key: "path", label: "Below the path", placeholder: "Every path" },
];

const asked: Field[] = [
  { key: "name", label: "Name of the exception", help: "Letters, digits, dashes and underscores" },
  { key: "rule", label: "Rule", type: "number", placeholder: "Every rule", help: "Empty means every rule" },
  { key: "field", label: "Parameter, cookie or header", placeholder: "Every field", help: "Empty means the whole request" },
  { key: "path", label: "Only below this path", placeholder: "Every path", help: "The smaller an exception is, the better the rest stays protected" },
  offField,
];

const tones = { critical: "bad", major: "bad", minor: "warn", informational: "plain" } as const;

/** Findings in the same field belong together, because one exception allows them all. */
function grouped(e: Event): Finding[][] {
  const out = new Map<string, Finding[]>();
  (e.findings ?? []).forEach((f, i) => {
    const key = f.field ? `${f.place} ${f.field}` : String(i);
    out.set(key, [...(out.get(key) ?? []), f]);
  });
  return [...out.values()];
}

/** What an exception for findings in one place looks like. */
function suggest(e: Event, group: Finding[], taken: string[]): Item {
  const f = group[0]!;
  const base = `allow-${f.rule}`;
  let name = base;
  for (let n = 2; taken.includes(name); n++) name = `${base}-${n}`;
  const path = e.request?.split(" ")[1];
  // A field with an unusual name cannot be in an exception.
  const field = f.field && /^[A-Za-z0-9_.$@[\]-]{1,100}$/.test(f.field) ? f.field : undefined;
  return { name, rule: field && group.length > 1 ? undefined : f.rule, field, path: path && path !== "/" && /^\/[A-Za-z0-9._~/@:+=-]*$/.test(path) ? path : undefined };
}

type Policy = Config["policies"][number];

/** The policy behind a name in the log, which can be in a rule set: APPLY.RULE. */
function policyOf(c: Config, service = ""): Policy | undefined {
  const [name, rule] = service.split("/")[0]!.split(".");
  const p = c.policies.find((p) => p.name === name);
  return rule ? c.ruleSets?.find((s) => s.name === p?.ruleSet)?.policies.find((r) => r.name === rule) : p;
}
const profileOf = (c: Config, service?: string) => c.webFirewall?.profiles?.find((x) => x.name === policyOf(c, service)?.webFirewall?.profile);

/** Whether the firewall reads the requests of a policy, so that it can look for attacks in them. */
export const reads = (c: Config, p: Policy) => {
  const to = sentTo(c, p);
  return p.action === "allow" && !!to?.pool && ["https", "http"].includes(to.mode || (to.certificate ? "https" : "tcp"));
};

const Profiles = () => (
  <CollectionPage
    part
    name="webFirewall.profiles"
    noun="profile"
    title="Profiles"
    about="How strict to look, and what to leave alone. Policies choose one, and several can share it."
    empty="No profiles. Policies look for attacks in the usual way, without exceptions."
    fresh={() => ({ name: "" })}
    columns={[
      nameColumn,
      { head: "Level", cell: (i) => String(i.level ?? 1) },
      { head: "Applications", cell: (i) => <Words of={((i.apps as string[] | undefined) ?? []).map((a) => applications[a as keyof typeof applications] ?? a)} any="none" /> },
      { head: "Exceptions", cell: (i) => <Words of={((i.exceptions as Item[] | undefined) ?? []).map((x) => x.name)} any="none" /> },
      { head: "Used by", cell: (i, c) => <Words of={c.policies.filter((p) => p.webFirewall?.profile === i.name).map((p) => p.name)} any="no policy" /> },
    ]}
    fields={[
      nameField,
      descriptionField,
      { key: "level", label: "How suspicious to be", type: "number", placeholder: "1, up to 4", help: "Each step finds more attacks, and also takes more normal requests for one" },
      { key: "apps", label: "Applications that run there", type: "list", only: true, options: () => Object.entries(applications).map(([value, label]) => ({ value, label })), help: "Leaves alone what is normal for them" },
      { key: "exceptions", label: "Exceptions", type: "items", fields: exceptionFields, fresh: { name: "" }, entry: "exception", help: "Normal requests that were taken for an attack. Allow, next to a suspicious request on this page, adds them for you" },
    ]}
  />
);

export function WebFirewall() {
  const draft = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const making = useContext(Making);
  const live = useQuery({ queryKey: ["web-firewall"], queryFn: () => take(client.GET("/status/web-firewall")), refetchInterval: 5000, enabled: onFirewall });
  const events = useQuery({ queryKey: ["events", "web"], queryFn: () => take(client.GET("/events", { params: { query: { kind: "web", limit: 100 } } })), refetchInterval: 5000, enabled: onFirewall });
  const [open, setOpen] = useState<{ event: Event; item: Item } | null>(null);
  if (making) return <Profiles />;
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const services = config.policies.filter((p) => reads(config, p));
  const names = (service?: string) => (profileOf(config, service)?.exceptions ?? []).map((x) => x.name);
  return (
    <>
      <PageHead title="WAF profiles" about="For the WAF, the web application firewall, which looks for attacks such as SQL injection in requests to your websites. A policy turns it on and can choose a profile." />
      <div className="mb-4 space-y-2 empty:hidden">
        {live.error && <Notice tone="bad">{live.error.message}</Notice>}
        {events.error && <Notice tone="bad">{events.error.message}</Notice>}
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
      </div>
      <Profiles />
      <Panel title="Look for attacks" className="mt-6 mb-6">
        <p className="border-b border-line px-5 py-3 text-sm text-soft">
          Start with Detect only: it writes attacks to the log and stops nothing. If no normal requests show up below after some days, change to Detect and block. It works after the commit and needs no module.
        </p>
        {services.length === 0 ? (
          <p className="px-5 py-8 text-center text-sm text-soft">
            It protects websites that a <Link to="/policies">policy</Link> sends to a load balancer, with a certificate or as HTTP. Add one first.
          </p>
        ) : (
          <Table head={["Policy", "Names", ""]} empty="">
            {services.map((s) => (
              <tr key={s.name} className={s.disabled ? "opacity-55" : ""}>
                <Cell className="font-medium">{s.name}</Cell>
                <Cell>{sentTo(config, s)?.hostNames?.join(", ") || "any"}</Cell>
                <Cell className="w-0">
                  <Choice
                    label={`Look for attacks in ${s.name}`}
                    value={s.webFirewall?.mode ?? "off"}
                    options={[
                      { value: "off", label: "Off" },
                      { value: "detect", label: "Detect only" },
                      { value: "block", label: "Detect and block" },
                    ]}
                    disabled={!operate || edit.isPending}
                    onChange={(v) =>
                      edit.mutate((c) => {
                        const found = c.policies.find((x) => x.name === s.name);
                        if (!found) return;
                        if (v === "off") delete found.webFirewall;
                        else found.webFirewall = { ...found.webFirewall, mode: v };
                      })
                    }
                  />
                </Cell>
              </tr>
            ))}
          </Table>
        )}
      </Panel>
      <div className="grid items-start gap-5 xl:grid-cols-2">
        {onFirewall && <Panel title="Protected now">
          <Table sorts head={["Service", "Attacks are", "Inspected", "Suspicious", "Stopped"]} empty={live.isPending ? "Loading…" : "Not running."}>
            {(live.data?.services ?? []).map((s) => (
              <tr key={s.name}>
                <Cell className="font-medium">{s.name}</Cell>
                <Cell>
                  <Tag tone={s.mode === "block" ? "good" : "warn"}>{s.mode === "block" ? "stopped" : "only logged"}</Tag>
                </Cell>
                {[s.inspected, s.suspicious, s.blocked].map((n, i) => (
                  <Cell key={i} sort={n} className="tabular-nums">
                    {n.toLocaleString()}
                  </Cell>
                ))}
              </tr>
            ))}
          </Table>
          {live.data?.rules && <p className="px-5 py-3 text-xs text-soft">OWASP Core Rule Set {live.data.rules}. New rules come with updates of the firewall.</p>}
        </Panel>}
        <Section
          config={config}
          part={{
            key: "webFirewall",
            title: "Settings",
            fields: [
              {
                key: "onFailure",
                label: "While the inspection starts or is down",
                type: "choice",
                none: "Let requests pass",
                options: () => [{ value: "deny", label: "Refuse requests to protected services" }],
              },
            ],
          }}
        />
      </div>
      {onFirewall && <div className="mt-6">
        <Panel title="Suspicious requests">
          <Table sorts head={["Time", "Result", "Request", "What was found"]} empty={events.isPending ? "Loading…" : "Nothing suspicious so far."}>
            {(events.data ?? []).map((e) => (
              <tr key={e.id}>
                <Cell sort={e.time} className="whitespace-nowrap">{when(e.time)}</Cell>
                <Cell>
                  <Tag tone={e.action === "block" ? "bad" : "warn"}>{e.action === "block" ? "stopped" : "logged"}</Tag>
                </Cell>
                <Cell>
                  <span className="font-medium">{e.service}</span>
                  <p className="max-w-xs font-mono text-xs break-all">{e.request}</p>
                  <p className="text-xs text-soft">
                    from <span className="font-mono">{e.source}</span>, reference <span className="font-mono">{e.reference}</span>
                  </p>
                </Cell>
                <Cell>
                  <ul className="min-w-80 space-y-3">
                    {grouped(e).map((group, i) => (
                      <li key={i} className="flex items-center gap-3">
                        <div className="min-w-0 flex-1 space-y-1.5">
                          {group[0]?.field && (
                            <p className="text-xs text-soft">
                              In the {group[0].place} <span className="font-mono break-all text-ink-2">{group[0].field}</span>
                            </p>
                          )}
                          {group.map((f) => (
                            <div key={f.rule}>
                              <Tag tone={tones[f.severity]}>{f.severity}</Tag> {f.message}
                              <span className="text-xs text-soft"> ({[f.category, `rule ${f.rule}`].filter(Boolean).join(", ")})</span>
                            </div>
                          ))}
                        </div>
                        {operate && policyOf(config, e.service)?.webFirewall && <Button onClick={() => setOpen({ event: e, item: suggest(e, group, names(e.service)) })}>Allow</Button>}
                      </li>
                    ))}
                  </ul>
                </Cell>
              </tr>
            ))}
          </Table>
        </Panel>
        <p className="mt-3 text-xs text-soft">Values are never kept, because they can be passwords. The same finding from the same address is written down once in ten seconds.</p>
      </div>}
      {open && (
        <Editor
          title={`Allow this for ${open.event.service}`}
          fields={asked}
          initial={open.item}
          config={config}
          keyField="name"
          taken={names(open.event.service)}
          onClose={() => setOpen(null)}
          onSave={(item) =>
            edit.mutateAsync((c) => {
              const p = policyOf(c, open.event.service);
              if (!p?.webFirewall) return;
              let f = profileOf(c, open.event.service);
              if (!f) {
                // Exceptions need a profile. It gets the name of the policy.
                const all = ((c.webFirewall ??= { onFailure: "allow" }).profiles ??= []);
                let name = p.name;
                for (let n = 2; all.some((x) => x.name === name); n++) name = `${p.name}-${n}`;
                f = { name };
                all.push(f);
                f = all.at(-1)!;
                p.webFirewall.profile = name;
              }
              (f.exceptions ??= []).push(item as NonNullable<typeof f.exceptions>[number]);
            })
          }
        />
      )}
    </>
  );
}
