import { useQuery } from "@tanstack/react-query";
import { LogOut, Map as MapIcon, Pencil, Plus, Trash2 } from "lucide-react";
import { useContext, useId, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { type Config, client, drop, samePath, take, useAction, useDraft, useEdit } from "../api";
import { CollectionPage, type Column, Words } from "../collection";
import { Editor, ended, expiresField, type Field, Input, type Item, same } from "../form";
import { Lines } from "../lines";
import { FilterBar, type FilterField, type Filters } from "../filters";
import { making, Making } from "../making";
import { Select } from "../picker";
import { offRow, setOff, Turn } from "../turn";
import { Button, Cell, IconButton, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { fixedObjects, users } from "../objects";
import { sentTo } from "../policy";
import { live as onFirewall } from "../scope";
import { DetectionSettings, type DeviceKind, Found, kindFields, kinds, systems } from "./found";

export const roles = [
  { value: "admin", label: "Administrator: everything" },
  { value: "operator", label: "Operator: everything except users, sign-in and the SSH bastion" },
  { value: "viewer", label: "Viewer: look only" },
  { value: "updater", label: "Updater: change dynamic objects only" },
  { value: "metrics", label: "Metrics: read the measurements only" },
];

const nameField: Field = { key: "name", label: "Name", help: "Letters, digits, dots, dashes, underscores and @" };
const descriptionField: Field = { key: "description", label: "Description" };
const roleField: Field = { key: "role", label: "Role on the firewall", type: "choice", none: "None", options: () => roles };
const kindsOfAccess = [
  { value: "portal", label: "SSL VPN portal" },
  { value: "vpn", label: "VPN: every kind into the firewall" },
  { value: "bastion", label: "SSH bastion" },
  { value: "websites", label: "Published websites with pre-authentication" },
  { value: "none", label: "None of these" },
];
const accessField = (help: string): Field => ({ key: "access", label: "Remote access", type: "list", only: true, any: "Whatever names them", options: () => kindsOfAccess, help });
const accessColumn: Column = { head: "Remote access", cell: (i) => <Words of={(i.access as string[] | undefined)?.map((a) => (a === "vpn" ? "VPN" : a))} any="not limited" /> };
const nameColumn: Column = {
  head: "Name",
  cell: (i) => (
    <>
      <span className="font-medium">{String(i.name)}</span>
      {i.description ? <p className="text-xs text-soft">{String(i.description)}</p> : null}
    </>
  ),
};
const roleColumn: Column = { head: "Role", cell: (i) => (i.role ? <Tag>{String(i.role)}</Tag> : <span className="text-soft">none</span>) };

const useUsers = () => useQuery({ queryKey: ["users"], queryFn: () => take(client.GET("/users")), refetchInterval: 15000, enabled: onFirewall });

export function Users() {
  const live = useUsers();
  const reset = useAction((name: string) => take(client.DELETE("/users/{name}/two-factor", { params: { path: { name } } })));
  const outside = live.data?.filter((u) => u.source) ?? [];
  return (
    <div className="space-y-10">
      {onFirewall && <div>
        <CollectionPage
          name="users"
          noun="user"
          title="Users"
          about="People and programs that manage the firewall, use its VPN, or appear in policies."
          empty="No users yet."
          fresh={() => ({ name: "" })}
          columns={[
            nameColumn,
            roleColumn,
            accessColumn,
            { head: "Ends", cell: (i) => (i.expires ? ended(i.expires) ? <Tag tone="warn">expired</Tag> : when(String(i.expires)) : "—") },
            {
              head: "Signs in with",
              cell: (i) => {
                const s = live.data?.find((u) => u.name === i.name);
                return (
                  <span className="flex flex-wrap items-center gap-1">
                    {i.password ? <Tag>password</Tag> : null}
                    {s?.twoFactor && (
                      <>
                        <Tag tone="good">second factor</Tag>
                        <Button look="quiet" disabled={reset.isPending} onClick={() => reset.mutate(String(i.name))}>
                          Reset
                        </Button>
                      </>
                    )}
                    {i.email ? <span className="text-soft">{String(i.email)}</span> : null}
                  </span>
                );
              },
            },
            { head: "Last sign-in", cell: (i) => { const t = live.data?.find((u) => u.name === i.name)?.lastSignIn; return t ? when(t) : "—"; } },
          ]}
          fields={[
            nameField,
            descriptionField,
            roleField,
            accessField("What the user may use at all, together with what the groups of the user allow. Empty here and there means everything that names the user"),
            { key: "password", label: "Password", type: "password", help: "At least 10 characters. Empty means the user signs in only through an outside service" },
            { key: "email", label: "Mail address", help: "The address this user has at an outside sign-in service, such as Google" },
            {
              key: "sshKeys",
              label: "SSH keys",
              type: "items",
              help: "Public keys for the command line over SSH and for the SSH bastion. A user with a second factor is asked for the code too",
              fields: [
                { key: "name", label: "Name", placeholder: "laptop" },
                { key: "key", label: "Public key", placeholder: "ssh-ed25519 AAAA…" },
              ],
            },
            { ...expiresField, help: "For a guest. After this time the user is refused everywhere. Empty means no end" },
            { key: "disabled", label: "Turn off this user", type: "check" },
          ]}
        >
          {reset.error && <Notice tone="bad">{reset.error.message}</Notice>}
          {outside.length > 0 && (
            <Panel title="Signed in through an outside service" className="mt-4">
              <Table head={["Name", "Role", "Groups", "Service"]} empty="">
                {outside.map((u) => (
                  <tr key={u.name}>
                    <Cell>{u.name}</Cell>
                    <Cell>{u.role ?? "none"}</Cell>
                    <Cell>
                      <Words of={u.groups} />
                    </Cell>
                    <Cell>{u.source}</Cell>
                  </tr>
                ))}
              </Table>
            </Panel>
          )}
        </CollectionPage>
      </div>}
      <CollectionPage
        name="groups"
        minor={onFirewall}
        noun="group"
        title="Groups"
        about="Users with the same role or the same policies."
        empty="No groups yet."
        fresh={() => ({ name: "" })}
        columns={[nameColumn, roleColumn, accessColumn, { head: "Members", cell: (i) => <Words of={i.members} any="none" /> }, { head: "Outside groups", cell: (i) => <Words of={i.external} /> }]}
        fields={[
          nameField,
          descriptionField,
          { key: "members", label: "Members", type: "list", only: true, options: users },
          roleField,
          accessField("What the members may use at all. Somebody in several groups may use what any of them allows"),
          { key: "external", label: "Outside groups", type: "list", help: "Names of groups at your sign-in service, or for Microsoft 365 their object IDs. Their members are in this group too" },
        ]}
      />
    </div>
  );
}

/** How a device without a password joins through the RADIUS server. */
const joinFields: Field[] = [
  { key: "admit", label: "Let it join Wi-Fi and network sockets without a password", type: "check", help: "Where an access point or switch asks the RADIUS server for hardware addresses. For printers and the like, as others can fake the address" },
  { key: "vlan", label: "VLAN", type: "number", placeholder: "the one of the access point or switch", show: (i) => Boolean(i.admit) },
];

export const deviceFields: Field[] = [
  { key: "name", label: "Name", help: "Letters, digits, dashes and underscores" },
  descriptionField,
  { key: "user", label: "Belongs to", type: "choice", none: "Nobody", options: users },
  { key: "macs", label: "Hardware addresses", type: "list", placeholder: "00:11:22:33:44:55", help: "Phones can use another address on each network. Take the one shown for this network" },
  { key: "addresses", label: "IP addresses", net: {}, type: "list", options: fixedObjects, help: "Only for a device behind another router" },
  ...kindFields,
  ...joinFields,
];

export function Devices() {
  // A menu of another page only wants the dialog for a new one.
  const making = useContext(Making);
  const list = (
    <CollectionPage
      name="devices"
      part={onFirewall && !making}
      noun="device"
      title={onFirewall ? "Named devices" : "Devices"}
      about="Devices that policies, objects and limits can name, and whose they are. This recognises a device and does not prove who uses it, because addresses can be faked."
      empty={onFirewall ? "None yet. Add one from the list above." : "No devices yet."}
      fresh={() => ({ name: "" })}
      columns={[nameColumn, { head: "Counts as", cell: (i) => [i.kind && kinds[i.kind as DeviceKind]?.label, i.system && systems[i.system as keyof typeof systems]].filter(Boolean).join(" · ") || <span className="text-soft">what is found out</span> }, { head: "Belongs to", cell: (i) => String(i.user ?? "—") }, { head: "Hardware addresses", cell: (i) => <Words of={i.macs} /> }, { head: "IP addresses", cell: (i) => <Words of={i.addresses} /> }]}
      fields={deviceFields}
    />
  );
  if (!onFirewall || making) return list;
  return (
    <>
      <PageHead title="Devices" about="What the firewall found on your networks. Add a device to an object to use it in policies.">
        <Link to="/map" className="az-btn az-btn--secondary">
          <MapIcon size={16} /> Network map
        </Link>
        <DetectionSettings />
      </PageHead>
      <Found />
      {list}
    </>
  );
}

const kind = (...t: string[]) => (i: Item) => t.includes(String(i.type));
const providerFields: Field[] = [
  { key: "name", label: "Name", help: "Letters, digits, dashes and underscores" },
  { key: "label", label: "Text on the button", placeholder: "Google", show: kind("oidc", "saml") },
  {
    key: "type",
    label: "Type",
    type: "choice",
    options: () => [
      { value: "oidc", label: "OpenID Connect, such as Google or Microsoft 365" },
      { value: "saml", label: "SAML" },
      { value: "ldap", label: "LDAP or Active Directory" },
      { value: "radius", label: "RADIUS" },
    ],
  },
  { key: "issuer", label: "Address of the service", placeholder: "https://accounts.google.com", show: kind("oidc"), below: (i) => (String(i.issuer).includes("login.microsoftonline.com") ? <p className="mt-1.5 text-xs text-soft">Put the directory (tenant) ID of your company in this address. The overview of the application in the Entra admin center shows it</p> : null) },
  { key: "clientId", label: "Client ID", show: kind("oidc") },
  { key: "clientSecret", label: "Client secret", type: "password", show: kind("oidc") },
  { key: "metadataUrl", label: "Metadata address", help: "If the service has none, fill in the next three instead", show: kind("saml") },
  { key: "entityId", label: "Entity ID", show: kind("saml") },
  { key: "ssoUrl", label: "Sign-in address", show: kind("saml") },
  { key: "server", label: "Address of the server", placeholder: "ldaps://dc1.example.com", help: "For LDAP it starts with ldaps:// or ldap://, and passwords are always encrypted. For RADIUS a name or IP address, with a port if it is not 1812", show: kind("ldap", "radius") },
  { key: "secret", label: "Shared secret", type: "password", show: kind("radius") },
  { key: "baseDn", label: "Where to look for users", placeholder: "dc=example,dc=com", show: kind("ldap") },
  { key: "bindUser", label: "Account that may look for users", placeholder: "firewall@example.com", show: kind("ldap") },
  { key: "bindPassword", label: "Password of that account", type: "password", show: kind("ldap") },
  { key: "userAttribute", label: "Attribute with the user name", help: "Empty means sAMAccountName for Active Directory and uid for others", show: kind("ldap") },
  { key: "certificate", label: "Certificate", help: "For LDAP only needed if your own authority signed the certificate of the server", show: kind("saml", "ldap") },
  { key: "domains", label: "Accept only these mail domains", type: "list", placeholder: "example.com", show: kind("oidc", "saml") },
  { key: "defaultGroup", label: "Everyone it accepts joins", type: "choice", none: "No group: only users and groups named here can sign in", options: making((c) => c.groups.map((g) => ({ value: g.name })), "groups") },
  { key: "groupsClaim", label: "Name of the list of groups", placeholder: "groups", show: kind("oidc", "saml") },
  { key: "trustEmail", label: "Accept mail addresses that are not marked as verified", type: "check", help: "Only for a service whose users cannot choose their own address", show: kind("oidc") },
  { key: "disabled", label: "Turn off without deleting", type: "check" },
];
const settings: Field[] = [
  { key: "requireTwoFactor", label: "Users with a password here need a second factor", type: "check" },
  { key: "identifyDevices", label: "Treat a device as the user's while they are signed in here", type: "check", help: "Policies for that user then apply to the device" },
  { key: "sessionHours", label: "Hours until signing in again", type: "number", placeholder: "12" },
  { key: "url", label: "Address of this web interface", placeholder: "https://fw.example.com", help: "Outside services send people back there. Google and Microsoft need a real domain name, not an IP address" },
  { key: "visitorHost", label: "Name where visitors of published servers sign in", placeholder: "Each server by itself", help: "Such as login.example.com. One sign-in then opens all servers. A certificate of a policy with Pre-authentication must have the name" },
];

export function SignInSettings() {
  const { data, error } = useDraft();
  const edit = useEdit();
  const [item, setItem] = useState<Item | null>(null);
  const [open, setOpen] = useState<{ item: Item; at: number } | null>(null);
  const form = useId();
  if (!data) return <p className="text-soft">{error?.message ?? "Loading…"}</p>;
  const { config, problems } = data;
  const now = item ?? (config.signIn as Item);
  const list = config.signIn.providers ?? [];
  const change = (f: (l: NonNullable<Config["signIn"]["providers"]>) => void) =>
    edit.mutateAsync((c) => {
      c.signIn.providers ??= [];
      f(c.signIn.providers);
    });
  // Where outside services send visitors of published servers back to.
  const visited = config.signIn.visitorHost
    ? [config.signIn.visitorHost]
    : [...new Set([...config.policies, ...(config.ruleSets ?? []).flatMap((s) => s.policies)].filter((p) => p.signIn?.enabled && !p.disabled).flatMap((p) => sentTo(config, p)?.hostNames ?? []))];
  const end = (type: string) => (type === "saml" ? "metadata" : "callback");
  const base = (config.signIn.url ?? "").replace(/\/+$/, "") || "https://…";
  return (
    <>
      <PageHead title="Sign-in" about="How people sign in to the firewall: with a password here, or with Google, Microsoft 365, OIDC, SAML, LDAP, Active Directory or RADIUS. One administrator with a password here always stays, for when an outside service is down." />
      {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
      <div className="space-y-4">
        <Panel
          title="Settings"
          actions={
            <>
              {item && <Button onClick={() => setItem(null)}>Undo</Button>}
              <Button look="main" type="submit" form={form} disabled={!item || edit.isPending}>
                Save to draft
              </Button>
            </>
          }
        >
          <form
            id={form}
            className="@container space-y-3 px-4 py-3"
            onSubmit={(e) => {
              e.preventDefault();
              const kept = Object.fromEntries(Object.entries(now).filter(([k, v]) => v !== "" && v !== undefined && k !== "providers"));
              void edit.mutateAsync((c) => void (c.signIn = { ...kept, providers: c.signIn.providers })).then(() => setItem(null), () => {});
            }}
          >
            <Lines fields={settings}>{(f) => (
              <Input key={f.key} field={f} item={now} config={config} onChange={(v) => setItem({ ...now, [f.key]: v })} problems={problems.filter((p) => same(now[f.key], (config.signIn as Item)[f.key]) && samePath(p.path, ["signIn", f.key])).map((p) => p.message)} />
            )}</Lines>
          </form>
        </Panel>
        <Panel title="Outside services">
          <Table head={["Name", "Type", "Address", ""]} empty="None. People sign in with a password on this firewall.">
            {list.map((p, i) => (
              <tr key={p.name} className={offRow(p.disabled)}>
                <Cell>
                  <Turn name={p.name} off={!!p.disabled} path={["signIn", "providers", p.name]} disabled={edit.isPending} onTurn={(off) => void change((l) => l.filter((x) => x.name === p.name).forEach((x) => setOff(x, off))).catch(() => {})}>
                    <span className="font-medium">{p.label || p.name}</span>
                  </Turn>
                  {problems
                    .filter((x) => samePath(x.path, ["signIn", "providers", p.name]))
                    .map((x) => (
                      <p key={x.message} className="mt-1 max-w-sm text-xs text-bad">
                        {x.message}
                      </p>
                    ))}
                </Cell>
                <Cell>{{ oidc: "OpenID Connect", saml: "SAML", ldap: "LDAP", radius: "RADIUS" }[p.type]}</Cell>
                <Cell>
                  {p.server ? <code className="break-all">{p.server}</code> : (
                    <>
                      Give it <code className="break-all">{`${base}/api/v1/sign-in/${p.name}/${end(p.type)}`}</code>
                      {visited.map((h) => (
                        <p key={h}>
                          and for visitors <code className="break-all">{`https://${h}/.ngfw/sign-in/${p.name}/${end(p.type)}`}</code>
                        </p>
                      ))}
                    </>
                  )}
                </Cell>
                <Cell className="w-0 py-1">
                  <div className="flex justify-end">
                    <IconButton label={`Edit ${p.name}`} onClick={() => setOpen({ item: p, at: i })}>
                      <Pencil size={16} />
                    </IconButton>
                    <IconButton label={`Delete ${p.name}`} disabled={edit.isPending} onClick={() => void change((l) => drop(l, (x) => x.name === p.name)).catch(() => {})}>
                      <Trash2 size={16} />
                    </IconButton>
                  </div>
                </Cell>
              </tr>
            ))}
          </Table>
          <div className="flex flex-wrap gap-2 p-4">
            <Button onClick={() => setOpen({ item: { name: "google", label: "Google", type: "oidc", issuer: "https://accounts.google.com" }, at: -1 })}>
              <Plus size={16} /> Add Google
            </Button>
            <Button onClick={() => setOpen({ item: { name: "microsoft", label: "Microsoft", type: "oidc", issuer: "https://login.microsoftonline.com/TENANT-ID/v2.0" }, at: -1 })}>
              <Plus size={16} /> Add Microsoft 365
            </Button>
            <Button onClick={() => setOpen({ item: { name: "", type: "oidc" }, at: -1 })}>
              <Plus size={16} /> Add another service
            </Button>
          </div>
        </Panel>
      </div>
      {onFirewall && <Visitors />}
      {open && (
        <Editor
          title={open.at < 0 ? "Add service" : `Edit ${String(open.item.name)}`}
          fields={providerFields}
          initial={open.item}
          config={config}
          problems={problems}
          path={open.at < 0 ? [] : ["signIn", "providers", String(open.item.name)]}
          keyField="name"
          of="signIn.providers"
          taken={list.filter((_, i) => i !== open.at).map((p) => p.name)}
          onClose={() => setOpen(null)}
          onSave={(v) =>
            change((l) => {
              const p = v as (typeof l)[number];
              const i = open.at < 0 ? -1 : l.findIndex((x) => x.name === open.item.name);
              if (i < 0) l.push(p);
              else l[i] = p;
            })
          }
        />
      )}
    </>
  );
}

/** Who signed in to reach published servers. */
function Visitors() {
  const now = useQuery({ queryKey: ["visitors"], queryFn: () => take(client.GET("/status/visitors")), refetchInterval: 5000 });
  const end = useAction((user: string) => take(client.DELETE("/status/visitors/{user}", { params: { path: { user } } })));
  return (
    <div className="mt-4">
      {end.error && <Notice tone="bad">{end.error.message}</Notice>}
      <Panel title="Visitors of published servers">
        <Table head={["User", "From", "Since", "Until", "May reach", ""]} empty="Nobody signed in. Add Pre-authentication to a policy that sends visitors to a load balancer with HTTPS.">
          {(now.data ?? []).map((v) => (
            <tr key={`${v.user} ${v.since}`}>
              <Cell>
                {v.user} {v.source && <Tag>{v.source}</Tag>}
              </Cell>
              <Cell className="font-mono">{v.address}</Cell>
              <Cell className="whitespace-nowrap">{when(v.since)}</Cell>
              <Cell className="whitespace-nowrap">{when(v.until)}</Cell>
              <Cell>{v.servers.join(", ") || "—"}</Cell>
              <Cell className="w-0 py-1">
                <IconButton label={`Sign ${v.user} out everywhere`} disabled={end.isPending} onClick={() => end.mutate(v.user)}>
                  <LogOut size={16} />
                </IconButton>
              </Cell>
            </tr>
          ))}
        </Table>
      </Panel>
    </div>
  );
}

const auditFields: FilterField[] = [
  { field: "user", label: "User" },
  { field: "from", label: "From", hint: "Address, network or console" },
  { field: "action", label: "What", hint: "Such as Make the draft*" },
  { field: "result", label: "Result" },
  { field: "token", label: "API token" },
];
const spans = [{ value: "", label: "Any time" }, { value: "1", label: "Last 24 hours" }, { value: "7", label: "Last 7 days" }, { value: "31", label: "Last 31 days" }, { value: "365", label: "Last year" }];

export function Audit() {
  const [params, setParams] = useSearchParams();
  const [limit, setLimit] = useState(200);
  const search = params.get("search") ?? "";
  const days = params.get("days") ?? "";
  const set = (change: Record<string, string>) => setParams(Object.fromEntries(Object.entries({ search, days, ...change }).filter(([, v]) => v)), { replace: true });
  const ask = (text: string, most: number) => take(client.GET("/audit", { params: { query: { limit: most, search: text || undefined, since: days ? new Date(Date.now() - Number(days) * 86_400_000).toISOString() : undefined } } }));
  const log = useQuery({ queryKey: ["audit", search, days, limit], queryFn: () => ask(search, limit), refetchInterval: 15000, placeholderData: (old) => old });
  const filters: Filters = {
    fields: auditFields,
    search,
    onChange: (v) => set({ search: v }),
    about: ["audit", days],
    load: async (field, rest) => {
      const n = new Map<string, number>();
      for (const e of await ask(rest, 1000)) {
        const v = { user: e.user, from: e.address ?? "console", action: e.action, result: e.ok ? "done" : "refused", token: e.token }[field];
        if (v) n.set(v, (n.get(v) ?? 0) + 1);
      }
      return [...n].map(([value, count]) => ({ value, count })).sort((a, b) => b.count - a.count);
    },
  };
  return (
    <>
      <PageHead title="Audit record" about="Who signed in and who changed what. Newest first." />
      <FilterBar f={filters} first={5} placeholder="Any words, or (user:ann or from:192.168.1.0/24) result:refused">
        <Select label="Time" className="w-auto! max-md:w-full!" value={days} onChange={(v) => set({ days: v })} options={spans} />
      </FilterBar>
      {log.error && <Notice tone="bad">{log.error.message}</Notice>}
      <Panel>
        <Table filtered sorts head={["Time", "User", "From", "What"]} empty={search || days ? "Nothing matches." : "Nothing recorded yet."}>
          {(log.data ?? []).map((e, i) => (
            <tr key={`${e.time}-${i}`}>
              <Cell sort={e.time} className="whitespace-nowrap">{when(e.time)}</Cell>
              <Cell>
                {e.user} {e.token && <Tag>token {e.token}</Tag>}
              </Cell>
              <Cell className={e.address ? "font-mono" : ""}>{e.address ?? "console"}</Cell>
              <Cell className="min-w-64">
                {e.action} {!e.ok && <Tag tone="bad">refused</Tag>}
                {e.detail && <p className="text-xs break-words text-soft">{e.detail}</p>}
              </Cell>
            </tr>
          ))}
        </Table>
      </Panel>
      {(log.data?.length ?? 0) >= limit && limit < 1000 && (
        <div className="mt-4 text-center">
          <Button onClick={() => setLimit(1000)}>Show more</Button>
        </div>
      )}
    </>
  );
}
