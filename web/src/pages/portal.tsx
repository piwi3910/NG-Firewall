import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { client, type Config, take, useAction, useDraft, useEdit, useRights } from "../api";
import { CollectionPage, Words } from "../collection";
import { Feature, turn } from "../feature";
import type { Field } from "../form";
import { certificates, fixedObjects, people } from "../objects";
import { live as onFirewall } from "../scope";
import { Button, Cell, Notice, PageHead, Panel, Switch, Table, Tag, when } from "../ui";
import { serverFields } from "./bastion";
import { addressObjects, descriptionField, nameColumn, nameField, names } from "./collections";
import { Section } from "./system";
import { texts } from "../texts/portal";

const settings: Field[] = [
  { key: "hostName", label: "Portal hostname", placeholder: "vpn.example.com", help: texts.hostName },
  { key: "certificate", label: "Certificate", type: "choice", options: certificates, help: texts.certificate },
  { key: "from", label: "Allowed source zones", type: "list", only: true, options: names("zones"), help: texts.from },
  { key: "title", label: "Title", placeholder: "the name of the portal", help: texts.title },
  { key: "sources", label: "Allowed source addresses", type: "list", only: true, options: addressObjects, help: texts.sources },
  { key: "port", label: "Port", type: "number", placeholder: "443", help: texts.port },
  { key: "withoutTwoFactor", label: "Allow users without MFA", type: "check", help: texts.withoutTwoFactor },
];

const website = (i: Record<string, unknown>) => (i.kind ?? "website") === "website";
const rdp = (i: Record<string, unknown>) => i.kind === "rdp";
const appFields: Field[] = [
  nameField,
  { key: "label", label: "Label", placeholder: "the name", help: texts.label },
  { ...descriptionField, help: texts.name },
  {
    key: "kind",
    label: "Type", help: texts.kind,
    type: "choice",
    none: "Web application",
    options: () => [
      { value: "rdp", label: "Remote desktop (RDP)" },
      { value: "vnc", label: "Remote desktop (VNC)" },
    ],
  },
  { key: "address", label: "Address", net: {}, options: fixedObjects, help: texts.address },
  { key: "port", label: "Port", help: texts.port2, type: "number", placeholder: "80, 443 with https, 3389 for RDP, 5900 for VNC" },
  { key: "users", label: "Allowed users", type: "list", only: true, options: people, help: texts.users },
  {
    key: "serverTls",
    label: "Backend encryption", help: texts.serverTls,
    type: "choice",
    none: "None (HTTP)",
    options: () => [
      { value: "no-verify", label: "HTTPS, skip certificate verification" },
      { value: "verify", label: "HTTPS, verify certificate" },
    ],
    show: website,
  },
  { key: "hostName", label: "Portal hostname of the application", placeholder: "nas.vpn.example.com", show: website, more: true, help: texts.hostName2 },
  { key: "path", label: "Start path", help: texts.path, placeholder: "/", show: website, more: true },
  { key: "files", label: "Allow file transfer", type: "check", show: rdp, help: texts.files },
  { key: "withoutNla", label: "Allow computers without NLA", type: "check", show: rdp, more: true, help: texts.withoutNla },
  { key: "disabled", label: "Disabled", help: texts.disabled, type: "check" },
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
        <Table sorts head={["User", "From", "Since", "May open", "Terminals, files and screens", ""]} empty="Nobody is signed in.">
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

/** Offers a server of the SSH bastion on the portal, or its files. */
function Offered({ server, of, label }: { server: Record<string, unknown>; of: "portal" | "portalFiles"; label: string }) {
  const edit = useEdit();
  const { operate } = useRights();
  const on = Boolean(server[of]);
  const turnTo = () =>
    edit.mutate((c) => {
      const s = c.sshServers?.find((x) => x.name === server.name);
      if (!s) return;
      if (on) delete s[of];
      else s[of] = true;
      // Files are next to the terminal, so they do not stay without it.
      if (!s.portal) delete s.portalFiles;
    });
  return (
    <>
      <Switch on={on} label={`${String(server.name)} ${label}`} disabled={!operate || edit.isPending || (of === "portalFiles" && !server.portal)} onClick={turnTo} />
      {edit.error && <p className="mt-1 text-xs text-bad">{edit.error.message}</p>}
    </>
  );
}

/** Websites that policies publish and that ask for a sign-in, which can be on the portal too. */
function Sites({ config }: { config: Config }) {
  const edit = useEdit();
  const { operate } = useRights();
  const sites = config.policies.filter((p) => p.signIn?.enabled);
  if (!sites.length) return null;
  const turnTo = (name: string, on: boolean) =>
    edit.mutate((c) => {
      const s = c.policies.find((p) => p.name === name)?.signIn;
      if (s) s.portal = on || undefined;
    });
  return (
    <Panel title="Published websites with pre-authentication" about={texts.sites} className="mt-4">
      {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
      <Table head={["Published", "Policy", "Users"]} empty="">
        {sites.map((p) => (
          <tr key={p.name}>
            <Cell className="w-0">
              <Switch on={!!p.signIn?.portal} label={`${p.name} is published on the portal`} disabled={!operate || edit.isPending} onClick={() => turnTo(p.name, !p.signIn?.portal)} />
            </Cell>
            <Cell>
              <Link className="text-link" to={`/policies?open=${encodeURIComponent(`policies:${p.name}`)}`}>{p.name}</Link>
            </Cell>
            <Cell>
              <Words of={p.users} any="everyone who can sign in" />
            </Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

export function SslVpn() {
  const draft = useDraft();
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  return (
    <>
      <PageHead title="SSL VPN" about={texts.sslVpn} />
      <div className="mb-4 space-y-4">
        <Feature
          title="SSL VPN portal"
          part="portal"
          value={config.portal?.enabled ? "on" : "off"}
          modes={[
            { value: "off", label: "Off", about: texts.off },
            { value: "on", label: "On", about: texts.on },
          ]}
          onChange={(c, v) => turn(c, "portal", v === "on")}
        >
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
        empty="No applications yet."
        fresh={() => ({ name: "", address: "" })}
        columns={[
          nameColumn,
          { head: "Type", cell: (i) => (website(i) ? "Website" : <>{String(i.kind).toUpperCase()} {rdp(i) && i.withoutNla ? <Tag tone="warn">without NLA</Tag> : null}{i.kind === "vnc" ? <Tag tone="warn">not encrypted</Tag> : null}</>) },
          { head: "Address", cell: (i) => <span className="font-mono">{`${i.address}${i.port ? ` port ${i.port}` : ""}`}</span> },
          { head: "Users", cell: (i) => <Words of={i.users} any="nobody" /> },
        ]}
        fields={appFields}
      />
      <CollectionPage
        part
        name="sshServers"
        minor
        noun="SSH server"
        title="SSH sessions"
        about={texts.ssh}
        empty="No SSH servers yet."
        fresh={() => ({ name: "", address: "", portal: true })}
        columns={[
          { head: "Published", cell: (i) => <Offered server={i} of="portal" label="is published on the portal" /> },
          nameColumn,
          { head: "Address", cell: (i) => <span className="font-mono">{`${i.address}${i.port ? ` port ${i.port}` : ""}`}</span> },
          { head: "Users", cell: (i) => <Words of={i.users} any="nobody" /> },
          { head: "File transfer", cell: (i) => <Offered server={i} of="portalFiles" label="allows file transfer on the portal" /> },
          { head: "", cell: (i) => <div className="flex flex-wrap gap-1">{i.disabled ? <Tag>disabled</Tag> : null}{i.record ? <Tag>recorded</Tag> : null}{i.approval ? <Tag>approval</Tag> : null}</div> },
        ]}
        // The first column would have a switch for the whole server, next to the one for the portal.
        fields={serverFields.filter((f) => f.key !== "disabled")}
      />
      <Sites config={config} />
    </>
  );
}
