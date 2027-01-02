import { useQuery } from "@tanstack/react-query";
import { Pencil } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { client, type Config, samePath, take, useDraft, useEdit, useRights } from "../api";
import { useGlobal } from "../central";
import { CollectionPage, Words } from "../collection";
import { PolicyModes } from "../feature";
import { Editor, type Field, type Item } from "../form";
import { type About, Help } from "../help";
import { people } from "../objects";
import { live } from "../scope";
import { setOff, Turn } from "../turn";
import { Cell, IconButton, Notice, Panel, Switch, Table, Tag, when } from "../ui";
import { texts } from "../texts/company";
import { addressObjects, descriptionField, nameColumn, nameField, names } from "./collections";

type Restriction = NonNullable<Config["tenantRestrictions"]>[number];
type Service = NonNullable<Restriction["services"]>[number];

/** The cloud services that can be restricted. tenant is what its tenants are called there. */
const services: { value: Service["service"]; label: string; tenant: string; placeholder: string; about: About }[] = [
  { value: "google", label: "Google Workspace", tenant: "Allowed domains", placeholder: "example.com", about: texts.google },
  { value: "microsoft", label: "Microsoft 365", tenant: "Allowed domains or tenant IDs", placeholder: "example.com", about: texts.microsoft },
  { value: "microsoft-v2", label: "Microsoft 365 (tenant restrictions v2)", tenant: "Tenant ID:policy ID", placeholder: "3f2504e0-…:7c9e6679-…", about: texts.microsoftV2 },
  { value: "chatgpt", label: "ChatGPT Enterprise", tenant: "Allowed workspace IDs", placeholder: "3f2504e0-4f89-41d3-9a0c-0305e82c3301", about: texts.chatgpt },
  { value: "openai", label: "OpenAI API", tenant: "Allowed organization IDs", placeholder: "org-abc123", about: texts.openai },
  { value: "claude", label: "Claude Enterprise and API", tenant: "Allowed organization IDs", placeholder: "3f2504e0-4f89-41d3-9a0c-0305e82c3301", about: texts.claude },
  { value: "cursor", label: "Cursor", tenant: "Allowed organizations and teams", placeholder: "org:1001", about: texts.cursor },
  { value: "github", label: "GitHub Enterprise Cloud", tenant: "Allowed enterprise IDs", placeholder: "1234", about: texts.github },
  { value: "slack", label: "Slack Business+ and Enterprise", tenant: "Allowed workspace IDs", placeholder: "T0123ABCD", about: texts.slack },
  { value: "atlassian", label: "Atlassian Cloud", tenant: "Organization ID:policy ID", placeholder: "3f2504e0-…:7c9e6679-…", about: texts.atlassian },
  { value: "notion", label: "Notion Enterprise", tenant: "Allowed workspace IDs", placeholder: "3f2504e0-4f89-41d3-9a0c-0305e82c3301", about: texts.notion },
  { value: "webex", label: "Webex", tenant: "Allowed domains", placeholder: "example.com", about: texts.webex },
  { value: "dropbox", label: "Dropbox Enterprise", tenant: "Allowed team IDs", placeholder: "dbtid:AAB…", about: texts.dropbox },
];
const bypass: Field[] = [
  { key: "bypassUsers", label: "Bypass: users and groups", type: "list", only: true, any: "Nobody", options: people, help: texts.bypassUsers },
  { key: "bypassSources", label: "Bypass: source addresses", type: "list", only: true, any: "No address", options: addressObjects, help: texts.bypassSources },
];

const states = {
  enforced: { label: "Enforced", tone: "good" },
  partial: { label: "Partly enforced", tone: "warn" },
  "not-decrypted": { label: "Not decrypted", tone: "bad" },
  unused: { label: "Not applied", tone: "plain" },
  disabled: { label: "Disabled", tone: "plain" },
} as const;

/** All services of one restriction, each with its switch, tenants and bypass. */
function Services({ of, config }: { of: Restriction; config: Config }) {
  const edit = useEdit();
  const { operate } = useRights();
  const global = useGlobal();
  const problems = useDraft().data?.problems ?? [];
  const status = useQuery({ queryKey: ["tenant-restrictions"], queryFn: () => take(client.GET("/status/tenant-restrictions")), refetchInterval: 10_000, enabled: live });
  const [open, setOpen] = useState<Service["service"]>();
  const may = operate && !global.paths.some((p) => samePath(p, ["tenantRestrictions", of.name]));
  const now = status.data?.find((r) => r.name === of.name);
  const find = (service?: string) => of.services?.find((s) => s.service === service);
  const change = (service: Service["service"], f: (s: Service) => Service) =>
    edit.mutateAsync((c) => {
      const r = c.tenantRestrictions?.find((r) => r.name === of.name);
      if (!r) throw new Error(`The tenant restriction ${of.name} does not exist any more.`);
      const l = (r.services ??= []);
      const at = l.findIndex((s) => s.service === service);
      const next = f(at < 0 ? { service } : l[at]!);
      if (at < 0) l.push(next);
      else l[at] = next;
    });
  const chosen = services.find((s) => s.value === open);
  return (
    <Panel title={`Services: ${of.name}`} about={texts.services} className="mt-4">
      {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
      <Table head={["Service", "Allowed tenants", "Bypass", ...(live ? ["Status"] : []), ""]} empty="">
        {services.map((s) => {
          const mine = find(s.value);
          const on = !!mine && !mine.disabled;
          const path = ["tenantRestrictions", of.name, "services", s.value];
          const is = mine && now?.services.find((x) => x.service === s.value);
          const name = `${of.name}: ${s.label}`;
          const title = (
            <span className="inline-flex items-center gap-1.5">
              <span className="font-medium">{s.label}</span>
              <Help title={s.label} about={s.about} />
            </span>
          );
          const turn = (off: boolean) => {
            // Without a tenant, nobody could sign in.
            if (!off && !mine?.tenants?.length) setOpen(s.value);
            else void change(s.value, (x) => (setOff(x, off), x)).catch(() => {});
          };
          return (
            <tr key={s.value}>
              <Cell>
                {mine ? (
                  <Turn name={name} off={!on} path={path} disabled={!may || edit.isPending} onTurn={turn}>
                    {title}
                  </Turn>
                ) : (
                  <span className="flex min-h-6 items-center gap-2.5">
                    <Switch on={false} label={`${name} is used`} title="Turned off. Click to use it" disabled={!may || edit.isPending} onClick={() => turn(false)} />
                    <span className="opacity-50">{title}</span>
                  </span>
                )}
                {problems.filter((p) => samePath(p.path.slice(0, 4), path)).map((p) => (
                  <p key={p.message} className="mt-1 max-w-sm text-xs text-bad">
                    {p.message}
                  </p>
                ))}
              </Cell>
              <Cell className={on ? "" : "opacity-50"}>{mine?.tenants?.length ? <Words of={mine.tenants} any="" /> : <span className="text-soft">Any</span>}</Cell>
              <Cell className={on ? "" : "opacity-50"}>{mine ? <Words of={[...(mine.bypassUsers ?? []), ...(mine.bypassSources ?? [])]} any="None" /> : <span className="text-soft">—</span>}</Cell>
              {live && (
                <Cell>
                  {!mine ? (
                    <span className="text-soft">—</span>
                  ) : is ? (
                    <>
                      <Tag tone={states[is.state].tone}>{states[is.state].label}</Tag>
                      {is.reason && <p className="mt-1 max-w-sm text-xs text-soft">{is.reason}</p>}
                      {is.devices.map((d) => (
                        <p key={`${d.source} ${d.host} ${d.address}`} className="mt-1 max-w-sm text-xs text-soft">
                          <span className="font-mono">{d.source ?? "All devices"}</span>, {d.host}: {d.reason}, until {when(d.until)}
                        </p>
                      ))}
                    </>
                  ) : (
                    <span className="text-soft">Not committed</span>
                  )}
                </Cell>
              )}
              <Cell className="w-0 py-1">
                {may && (
                  <IconButton label={`Edit ${name}`} onClick={() => setOpen(s.value)}>
                    <Pencil size={16} />
                  </IconButton>
                )}
              </Cell>
            </tr>
          );
        })}
      </Table>
      {chosen && (
        <Editor
          title={`${of.name}: ${chosen.label}`}
          fields={[
            { key: "tenants", label: chosen.tenant, type: "list", placeholder: chosen.placeholder, help: chosen.about },
            ...(chosen.value === "microsoft" ? [{ key: "directory", label: "Directory (tenant) ID", placeholder: "3f2504e0-4f89-41d3-9a0c-0305e82c3301", help: texts.directory } satisfies Field] : []),
            ...bypass,
          ]}
          initial={(find(open) ?? { service: chosen.value }) as unknown as Item}
          config={config}
          problems={problems}
          path={["tenantRestrictions", of.name, "services", chosen.value]}
          onClose={() => setOpen(undefined)}
          onSave={(x) =>
            change(chosen.value, (was) => {
              const next = { ...x, service: chosen.value } as unknown as Service;
              // Whoever enters the first tenant wants it to count, and without one it cannot.
              if (!next.tenants?.length) next.disabled = true;
              else if (!was.tenants?.length) delete next.disabled;
              return next;
            })
          }
        />
      )}
    </Panel>
  );
}

/** Which accounts people may use in cloud services, and for which policies that counts. */
export function Company() {
  const draft = useDraft();
  const config = draft.data?.config;
  const all = config?.tenantRestrictions ?? [];
  const used = !!config?.proxy?.tenantRestriction || !!config?.policies.some((p) => p.tenantRestriction && !p.disabled);
  return (
    <CollectionPage
      name="tenantRestrictions"
      noun="tenant restriction"
      title="Tenant restrictions"
      about={texts.tenantRestrictions}
      empty="No tenant restrictions yet. All accounts can sign in to all services."
      fresh={() => ({ name: "", services: [{ service: "google", tenants: [] }] })}
      columns={[
        nameColumn,
        { head: "Restricted services", cell: (i) => <Words of={((i as Restriction).services ?? []).filter((s) => !s.disabled).map((s) => services.find((x) => x.value === s.service)?.label ?? s.service)} any="None" /> },
        {
          head: "Used by",
          cell: (i, c) => <Words of={[...c.policies, ...(c.ruleSets ?? []).flatMap((s) => s.policies)].filter((p) => p.tenantRestriction === i.name).map((p) => p.name).concat(c.proxy?.tenantRestriction === i.name ? ["Proxy"] : [])} any="No policy" />,
        },
      ]}
      fields={[
        nameField,
        descriptionField,
        {
          key: "services",
          label: "Services",
          help: texts.services,
          type: "items",
          fields: [
            { key: "service", label: "Service", type: "choice", options: () => services.map(({ value, label }) => ({ value, label })), help: texts.service },
            { key: "tenants", label: "Allowed tenants", type: "list", placeholder: "example.com", help: texts.tenants },
            ...bypass,
            { key: "disabled", label: "Disabled", type: "check", help: texts.disabled },
          ],
        },
      ]}
    >
      {config && (
        <div className="mt-4 space-y-4">
          {used && !config.decryption?.enabled ? (
            <Notice tone="bad">
              <p>
                Nothing is restricted, because <Link to="/decryption">SSL inspection</Link> is disabled.
              </p>
            </Notice>
          ) : (
            used && (
              <Notice tone="info">
                <p>
                  Clients have to trust the <Link to="/certificate">certificate</Link> of SSL inspection.
                </p>
              </Notice>
            )
          )}
          {all.map((r) => (
            <Services key={r.name} of={r} config={config} />
          ))}
          {all.length > 0 && (
            <PolicyModes
              title="Policies"
              about={texts.policies}
              value={(p) => p.tenantRestriction ?? ""}
              modes={[{ value: "", label: "No restriction" }, ...all.map((r) => ({ value: r.name, label: r.name }))]}
              onChange={(p, v) => {
                if (v) p.tenantRestriction = v;
                else delete p.tenantRestriction;
              }}
            />
          )}
        </div>
      )}
    </CollectionPage>
  );
}
