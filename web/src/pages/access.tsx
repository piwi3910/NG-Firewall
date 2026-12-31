import { useQuery } from "@tanstack/react-query";
import { LogOut, Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { type Config, client, samePath, take, useAction, useDraft, useEdit, useRights } from "../api";
import { CollectionPage, type Column, Words } from "../collection";
import { Editor, ended, expiresField, type Field, Input, type Item } from "../form";
import { making } from "../making";
import { Button, Cell, IconButton, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { fixedObjects, users } from "../objects";
import { live as onFirewall } from "../scope";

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
            <Panel title="Signed in through an outside service" className="mt-6">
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
        columns={[nameColumn, roleColumn, { head: "Members", cell: (i) => <Words of={i.members} any="none" /> }, { head: "Outside groups", cell: (i) => <Words of={i.external} /> }]}
        fields={[
          nameField,
          descriptionField,
          { key: "members", label: "Members", type: "list", only: true, options: users },
          roleField,
          { key: "external", label: "Outside groups", type: "list", help: "Names of groups at your sign-in service. Their members are in this group too" },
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
  { key: "addresses", label: "IP addresses", type: "list", options: fixedObjects, help: "Only for a device behind another router" },
  ...joinFields,
];

export function Devices() {
  const seen = useQuery({ queryKey: ["devices"], queryFn: () => take(client.GET("/status/devices")), refetchInterval: 10000, enabled: onFirewall });
  const edit = useEdit();
  const { operate } = useRights();
  const [adding, setAdding] = useState<Item | null>(null);
  const draft = useDraft();
  const have = draft.data?.config.devices.map((d) => d.name) ?? [];
  const listed = new Set(draft.data?.config.devices.flatMap((d) => d.macs ?? []).map((m) => m.toLowerCase().replaceAll("-", ":")));
  return (
    <>
      <CollectionPage
        name="devices"
        noun="device"
        title="Devices"
        about="Policies for a user apply to the devices listed here. This recognises a device and does not prove who uses it, because addresses can be faked."
        empty="No devices yet. Add one from the list of devices on your network below."
        fresh={() => ({ name: "" })}
        columns={[nameColumn, { head: "Belongs to", cell: (i) => String(i.user ?? "—") }, { head: "Hardware addresses", cell: (i) => <Words of={i.macs} /> }, { head: "IP addresses", cell: (i) => <Words of={i.addresses} /> }]}
        fields={deviceFields}
      >
        {onFirewall && <Panel title="On your network now" className="mt-6">
          {seen.error && <Notice tone="bad">{seen.error.message}</Notice>}
          <Table head={["Name", "User", "Interface", "Addresses", "Hardware address", ""]} empty="No device seen yet.">
            {(seen.data ?? []).map((d, i) => (
              <tr key={d.mac ?? i}>
                <Cell>{d.device ?? d.hostname ?? "—"}</Cell>
                <Cell>
                  {d.user ?? "—"} {d.source && <Tag>{d.source}</Tag>}
                </Cell>
                <Cell>{d.interface}</Cell>
                <Cell>
                  <Words of={d.addresses} />
                </Cell>
                <Cell className="font-mono">{d.mac ?? "—"}</Cell>
                <Cell className="w-0 py-1">
                  {operate && d.mac && !d.device && !listed.has(d.mac) && (
                    <Button look="quiet" onClick={() => setAdding({ name: (d.hostname ?? "").replace(/[^A-Za-z0-9_-]/g, "-").replace(/^[^A-Za-z]+/, "").slice(0, 31), macs: [d.mac] })}>
                      <Plus size={16} /> Add
                    </Button>
                  )}
                </Cell>
              </tr>
            ))}
          </Table>
        </Panel>}
      </CollectionPage>
      {adding && draft.data && (
        <Editor title="Add device" fields={deviceFields} initial={adding} config={draft.data.config} keyField="name" taken={have} onClose={() => setAdding(null)} onSave={(item) => edit.mutateAsync((c) => void c.devices.push(item as Config["devices"][number]))} />
      )}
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
      { value: "oidc", label: "OpenID Connect, such as Google" },
      { value: "saml", label: "SAML" },
      { value: "ldap", label: "LDAP or Active Directory" },
      { value: "radius", label: "RADIUS" },
    ],
  },
  { key: "issuer", label: "Address of the service", placeholder: "https://accounts.google.com", show: kind("oidc") },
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
  { key: "url", label: "Address of this web interface", placeholder: "https://fw.example.com", help: "Outside services send people back there. Google needs a real domain name, not an IP address" },
  { key: "visitorHost", label: "Name where visitors of published servers sign in", placeholder: "Each server by itself", help: "Such as login.example.com. One sign-in then opens all servers. A certificate of a policy with Sign in first must have the name" },
];

export function SignInSettings() {
  const { data, error } = useDraft();
  const edit = useEdit();
  const [item, setItem] = useState<Item | null>(null);
  const [open, setOpen] = useState<{ item: Item; at: number } | null>(null);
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
    : [...new Set([...config.policies, ...(config.ruleSets ?? []).flatMap((s) => s.policies)].filter((p) => p.signIn?.enabled && !p.disabled).flatMap((p) => p.sendTo?.hostNames ?? []))];
  const end = (type: string) => (type === "saml" ? "metadata" : "callback");
  const base = (config.signIn.url ?? "").replace(/\/+$/, "") || "https://…";
  return (
    <>
      <PageHead title="Sign-in" about="How people sign in to the firewall: with a password here, or with Google, OIDC, SAML, LDAP, Active Directory or RADIUS. One administrator with a password here always stays, for when an outside service is down." />
      {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
      <div className="space-y-5">
        <Panel title="Settings">
          <form
            className="max-w-2xl space-y-5 p-5"
            onSubmit={(e) => {
              e.preventDefault();
              const kept = Object.fromEntries(Object.entries(now).filter(([k, v]) => v !== "" && v !== undefined && k !== "providers"));
              void edit.mutateAsync((c) => void (c.signIn = { ...kept, providers: c.signIn.providers })).then(() => setItem(null), () => {});
            }}
          >
            {settings.map((f) => (
              <Input key={f.key} field={f} item={now} config={config} onChange={(v) => setItem({ ...now, [f.key]: v })} problems={problems.filter((p) => samePath(p.path, ["signIn", f.key])).map((p) => p.message)} />
            ))}
            <div className="flex justify-end gap-2">
              {item && <Button onClick={() => setItem(null)}>Undo</Button>}
              <Button look="main" type="submit" disabled={!item || edit.isPending}>
                Save to draft
              </Button>
            </div>
          </form>
        </Panel>
        <Panel title="Outside services">
          <Table head={["Name", "Type", "Address", ""]} empty="None. People sign in with a password on this firewall.">
            {list.map((p, i) => (
              <tr key={p.name} className={p.disabled ? "opacity-55" : ""}>
                <Cell>
                  <span className="font-medium">{p.label || p.name}</span>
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
                    <IconButton label={`Delete ${p.name}`} disabled={edit.isPending} onClick={() => void change((l) => void l.splice(l.findIndex((x) => x.name === p.name), 1)).catch(() => {})}>
                      <Trash2 size={16} />
                    </IconButton>
                  </div>
                </Cell>
              </tr>
            ))}
          </Table>
          <div className="flex flex-wrap gap-2 p-5">
            <Button onClick={() => setOpen({ item: { name: "google", label: "Google", type: "oidc", issuer: "https://accounts.google.com" }, at: -1 })}>
              <Plus size={16} /> Add Google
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
    <div className="mt-5">
      {end.error && <Notice tone="bad">{end.error.message}</Notice>}
      <Panel title="Visitors of published servers">
        <Table head={["User", "From", "Since", "Until", "May reach", ""]} empty="Nobody signed in. Add Sign in first to a policy that sends visitors to a server pool with HTTPS.">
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

export function Audit() {
  const [user, setUser] = useState("");
  const [limit, setLimit] = useState(200);
  const log = useQuery({ queryKey: ["audit", user, limit], queryFn: () => take(client.GET("/audit", { params: { query: { limit, user: user || undefined } } })), refetchInterval: 15000, placeholderData: (old) => old });
  const draft = useDraft();
  return (
    <>
      <PageHead title="Audit record" about="Who signed in and who changed what. Newest first.">
        <Input field={{ key: "user", label: "User", type: "choice", none: "Everyone", options: (c) => [...c.users.map((u) => u.name), "root", "unknown"].map((value) => ({ value })) }} item={{ user }} config={draft.data?.config ?? ({ users: [] } as unknown as Config)} onChange={(v) => setUser(String(v ?? ""))} />
      </PageHead>
      {log.error && <Notice tone="bad">{log.error.message}</Notice>}
      <Panel>
        <Table head={["Time", "User", "From", "What"]} empty="Nothing recorded yet.">
          {(log.data ?? []).map((e, i) => (
            <tr key={`${e.time}-${i}`}>
              <Cell className="whitespace-nowrap">{when(e.time)}</Cell>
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
