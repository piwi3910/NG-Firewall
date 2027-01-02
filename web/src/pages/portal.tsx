import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { client, take, useAction, useDraft } from "../api";
import { CollectionPage, Words } from "../collection";
import { Feature, turn } from "../feature";
import type { Field } from "../form";
import { certificates, fixedObjects, people } from "../objects";
import { live as onFirewall } from "../scope";
import { Button, Cell, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { descriptionField, nameColumn, nameField, names } from "./collections";
import { Section } from "./system";

const settings: Field[] = [
  { key: "hostName", label: "Portal hostname", placeholder: "vpn.example.com", help: "It must lead to this firewall. So must the names of its websites, such as with an entry for *.vpn.example.com" },
  { key: "certificate", label: "Certificate", type: "choice", options: certificates, help: "For the name of the portal and those of its websites. One for vpn.example.com and *.vpn.example.com fits all" },
  { key: "from", label: "Allowed source zones", type: "list", only: true, options: names("zones"), help: "No policy is needed" },
  { key: "title", label: "Title", placeholder: "the name of the portal", help: "What users see at the top, such as the name of your company" },
  { key: "sources", label: "Allowed source addresses", type: "list", only: true, options: names("addresses"), help: "Address objects. Empty means any address in those zones" },
  { key: "port", label: "Port", type: "number", placeholder: "443", help: "Published websites can use the same port" },
  { key: "withoutTwoFactor", label: "Allow users without MFA", type: "check", help: "Otherwise they set up an authenticator app at their first sign-in. Google, Microsoft and other sign-in services decide this themselves" },
];

const website = (i: Record<string, unknown>) => (i.kind ?? "website") === "website";
const appFields: Field[] = [
  nameField,
  { key: "label", label: "Label", placeholder: "the name", help: "What users see" },
  { ...descriptionField, help: "Users see this below the label" },
  {
    key: "kind",
    label: "Type",
    type: "choice",
    none: "Web application",
    options: () => [{ value: "vnc", label: "Remote desktop (VNC)" }],
  },
  { key: "address", label: "Address", net: {}, options: fixedObjects, help: "Host name or IP address of the server. Never the firewall itself" },
  { key: "port", label: "Port", type: "number", placeholder: "80, 443 with https, 5900 for a screen" },
  { key: "users", label: "Allowed users", type: "list", only: true, options: people, help: "Users and groups. Empty means nobody" },
  {
    key: "serverTls",
    label: "Backend encryption",
    type: "choice",
    none: "None (HTTP)",
    options: () => [
      { value: "no-verify", label: "HTTPS, skip certificate verification" },
      { value: "verify", label: "HTTPS, verify certificate" },
    ],
    show: website,
  },
  { key: "hostName", label: "Portal hostname of the application", placeholder: "nas.vpn.example.com", show: website, more: true, help: "Empty means the name of this app in front of that of the portal" },
  { key: "path", label: "Start path", placeholder: "/", show: website, more: true },
  { key: "disabled", label: "Disabled", type: "check" },
];

function Live() {
  const s = useQuery({ queryKey: ["portal"], queryFn: () => take(client.GET("/status/portal")), refetchInterval: 5000, enabled: onFirewall });
  const end = useAction((user: string) => take(client.DELETE("/status/visitors/{user}", { params: { path: { user } } })));
  const error = s.error ?? end.error;
  if (!s.data?.enabled) return error ? <Notice tone="bad">{error.message}</Notice> : null;
  const { users, sessions, address, running } = s.data;
  return (
    <>
      {error && <Notice tone="bad">{error.message}</Notice>}
      {!running && <Notice tone="bad">The portal does not answer. Nobody can use it now.</Notice>}
      <Panel title="Active sessions">
        <p className="px-4 py-4 text-sm text-soft">
          Portal URL: <a className="text-link" href={address} target="_blank" rel="noreferrer">{address}</a>
        </p>
        <Table sorts head={["User", "From", "Since", "May open", "SSH and VNC sessions", ""]} empty="Nobody is signed in.">
          {users.map((u) => (
            <tr key={u.user + u.since}>
              <Cell>
                {u.user} {u.source && <Tag>{u.source}</Tag>}
              </Cell>
              <Cell className="font-mono">{u.address}</Cell>
              <Cell sort={u.since} className="whitespace-nowrap">{when(u.since)}</Cell>
              <Cell sort={u.apps}>{u.apps}</Cell>
              <Cell>
                <Words of={sessions.filter((x) => x.user === u.user).map((x) => x.app)} any="—" />
              </Cell>
              <Cell className="w-0 py-1">
                <Button look="danger" title="On all devices, including open sessions" disabled={end.isPending} onClick={() => end.mutate(u.user)}>
                  Sign out
                </Button>
              </Cell>
            </tr>
          ))}
        </Table>
      </Panel>
    </>
  );
}

export function SslVpn() {
  const draft = useDraft();
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const host = config.portal?.hostName;
  const servers = (config.sshServers ?? []).filter((s) => s.portal);
  const sites = config.policies.filter((p) => p.signIn?.portal);
  return (
    <>
      <PageHead title="SSL VPN" about="Users open inside websites, terminals and screens in a browser, without a VPN program." />
      <div className="mb-4 space-y-4">
        <Feature
          title="SSL VPN portal"
          part="portal"
          value={config.portal?.enabled ? "on" : "off"}
          modes={[
            { value: "off", label: "Off", about: "Nobody can connect, and nothing runs." },
            { value: "on", label: "On", about: `Users sign in at ${host ? `https://${host}` : "the name below"} and see only what is theirs. Without a role they no longer get into this web interface.` },
          ]}
          onChange={(c, v) => turn(c, "portal", v === "on")}
        >
          <p className="text-sm text-soft">
            Then enter the name of the portal, choose a certificate and zones, and add apps. What a user or group may use at all, such as the portal or only a VPN, is under <Link to="/users">Users and groups</Link>.
          </p>
        </Feature>
        {onFirewall && <Live />}
        <Section config={config} part={{ key: "portal", title: "Settings", fields: settings }} />
      </div>
      <CollectionPage
        part
        name="portalApps"
        minor
        noun="application"
        title="Published applications"
        empty="No apps yet."
        fresh={() => ({ name: "", address: "" })}
        columns={[
          nameColumn,
          { head: "Type", cell: (i) => (website(i) ? "Website" : "VNC") },
          { head: "Address", cell: (i) => <span className="font-mono">{`${i.address}${i.port ? ` port ${i.port}` : ""}`}</span> },
          { head: "Users", cell: (i) => <Words of={i.users} any="nobody" /> },
        ]}
        fields={appFields}
      />
      <div className="mt-4">
        <Panel title="Also published">
          <dl className="grid gap-4 p-4 text-sm sm:grid-cols-2">
            <div>
              <dt className="text-soft">
                SSH terminals from the <Link className="text-link" to="/bastion">SSH bastion</Link>
              </dt>
              <dd className="mt-1">
                <Words of={servers.map((s) => s.name)} any="none" />
              </dd>
            </div>
            <div>
              <dt className="text-soft">
                Websites of <Link className="text-link" to="/policies">policies</Link> with pre-authentication
              </dt>
              <dd className="mt-1">
                <Words of={sites.map((s) => s.name)} any="none" />
              </dd>
            </div>
          </dl>
        </Panel>
      </div>
    </>
  );
}
