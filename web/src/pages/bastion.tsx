import { useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { base, client, take, useAction, useDraft } from "../api";
import { Feature, turn } from "../feature";
import { CollectionPage, Words } from "../collection";
import type { Field } from "../form";
import { bytes, Button, Cell, duration, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { descriptionField, nameColumn, nameField, names } from "./collections";
import { fixedObjects, people } from "../objects";
import { live as onFirewall } from "../scope";
import { Section } from "./system";
import { texts } from "../texts/bastion";


const settings: Field[] = [
  { key: "from", label: "Allowed source zones", help: texts.from, type: "list", only: true, options: names("zones") },
  { key: "sources", label: "Allowed source addresses", type: "list", only: true, options: names("addresses"), help: texts.sources },
  { key: "port", label: "Port", help: texts.port, type: "number", placeholder: "2222" },
  { key: "idleMinutes", label: "Idle timeout (minutes)", help: texts.idleMinutes, type: "number", placeholder: "never" },
  { key: "recordingDays", label: "Recording retention (days)", help: texts.recordingDays, type: "number", placeholder: "90" },
];

const serverFields: Field[] = [
  nameField,
  { ...descriptionField, help: texts.name },
  { key: "address", label: "Address", net: {}, options: fixedObjects, help: texts.address },
  { key: "port", label: "Port", help: texts.port2, type: "number", placeholder: "22" },
  { key: "users", label: "Allowed users", type: "list", only: true, options: people, help: texts.users },
  { key: "login", label: "Remote username", help: texts.login, placeholder: "the name of the user" },
  { key: "password", label: "Remote password", type: "password", help: texts.password },
  { key: "hostKey", label: "Host key", placeholder: "ssh-ed25519 AAAA…", help: texts.hostKey },
  { key: "record", label: "Session recording", type: "check", show: (i) => !i.tunnel, help: texts.record },
  { key: "portal", label: "Publish on the SSL VPN portal", type: "check", help: texts.portal },
  { key: "tunnel", label: "Allow ProxyJump (ssh -J)", type: "check", show: (i) => !i.record, help: texts.tunnel },
  { key: "disabled", label: "Disabled", help: texts.disabled, type: "check" },
];

const kinds = { shell: "shell", command: "command", files: "file transfer", tunnel: "ProxyJump" };

function Live() {
  const s = useQuery({ queryKey: ["bastion"], queryFn: () => take(client.GET("/status/bastion")), refetchInterval: 5000, enabled: onFirewall });
  const end = useAction((id: string) => take(client.DELETE("/status/bastion/sessions/{id}", { params: { path: { id } } })));
  const forget = useAction((name: string) => take(client.DELETE("/status/bastion/host-keys/{name}", { params: { path: { name } } })));
  const port = useDraft().data?.config.bastion?.port ?? 2222;
  const error = s.error ?? end.error ?? forget.error;
  if (!s.data?.enabled && !s.data?.publicKey) return error ? <Notice tone="bad">{error.message}</Notice> : null;
  return (
    <>
      {error && <Notice tone="bad">{error.message}</Notice>}
      {s.data.enabled && !s.data.running && <Notice tone="bad">The bastion does not answer. Nobody can connect to it now.</Notice>}
      <Panel title="Connect">
        <dl className="space-y-4 p-4 text-sm">
          {s.data.enabled && <div>
            <dt className="text-soft">Choose from a list of servers, or go to one at once</dt>
            <dd className="mt-1 space-y-1 font-mono break-all">
              <p>{`ssh -p ${port} user@${location.hostname}`}</p>
              <p>{`ssh -p ${port} user+server@${location.hostname}`}</p>
            </dd>
          </div>}
          <div>
            <dt className="text-soft">Host key fingerprint</dt>
            <dd className="mt-1 font-mono break-all">{s.data.fingerprint}</dd>
          </div>
          <div>
            <dt className="text-soft">Key of the bastion. Add this line to ~/.ssh/authorized_keys of the account on each server</dt>
            <dd className="mt-1 font-mono break-all">{s.data.publicKey}</dd>
          </div>
        </dl>
      </Panel>
      {s.data.enabled && <Panel title="Active sessions">
        <Table sorts head={["User", "From", "Server", "What", "Since", ""]} empty="Nobody is connected.">
          {s.data.sessions.map((x) => (
            <tr key={x.id}>
              <Cell>{x.user}</Cell>
              <Cell className="font-mono">{x.address}</Cell>
              <Cell>{x.server}</Cell>
              <Cell>
                {kinds[x.kind]} {x.recorded && <Tag>recorded</Tag>}
                {x.command && <p className="mt-1 max-w-sm truncate font-mono text-xs text-soft">{x.command}</p>}
              </Cell>
              <Cell sort={x.started} className="whitespace-nowrap">{when(x.started)}</Cell>
              <Cell className="w-0 py-1">
                <Button look="danger" disabled={end.isPending} onClick={() => end.mutate(x.id)}>
                  Disconnect
                </Button>
              </Cell>
            </tr>
          ))}
        </Table>
      </Panel>}
      {s.data.hostKeys.length > 0 && (
        <Panel title="Known hosts">
          <Table head={["Server", "Address", "Fingerprint", ""]} empty="">
            {s.data.hostKeys.map((k) => (
              <tr key={k.server}>
                <Cell>{k.server}</Cell>
                <Cell className="font-mono">{k.address}</Cell>
                <Cell className="font-mono break-all">{k.fingerprint}</Cell>
                <Cell className="w-0 py-1">
                  <Button look="quiet" title="Only if the server was reinstalled" disabled={forget.isPending} onClick={() => forget.mutate(k.server)}>
                    Remove
                  </Button>
                </Cell>
              </tr>
            ))}
          </Table>
        </Panel>
      )}
    </>
  );
}

function Recordings() {
  const list = useQuery({ queryKey: ["recordings"], queryFn: () => take(client.GET("/status/bastion/recordings")), refetchInterval: 30000, enabled: onFirewall });
  if (!list.data?.length) return list.error ? <Notice tone="bad">{list.error.message}</Notice> : null;
  return (
    <Panel title="Session recordings" about={{ doc: "ssh-bastion", text: "Terminal sessions in the asciicast format. Play a downloaded file with asciinema. Every download is recorded in the audit log." }}>
      <Table sorts head={["User", "Server", "Command", "Started", "Duration", "Size", ""]} empty="">
        {list.data.map((r) => (
          <tr key={r.id}>
            <Cell>{r.user}</Cell>
            <Cell>{r.server}</Cell>
            <Cell className="max-w-xs truncate font-mono">{r.command ?? "—"}</Cell>
            <Cell sort={r.started} className="whitespace-nowrap">{when(r.started)}</Cell>
            <Cell sort={r.seconds} className="whitespace-nowrap">{r.seconds < 60 ? `${r.seconds} s` : duration(r.seconds)}</Cell>
            <Cell sort={r.size} className="whitespace-nowrap">{bytes(r.size)}</Cell>
            <Cell className="w-0 py-1">
              <a className="az-iconbtn" aria-label={`Download the recording of ${r.user} on ${r.server}`} title="Download" href={`${base}/status/bastion/recordings/${r.id}`} download={`${r.server}-${r.id}.cast`}>
                <Download size={16} />
              </a>
            </Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

export function Bastion() {
  const draft = useDraft();
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  return (
    <>
      <PageHead title="SSH bastion" about={texts.sshBastion} />
      <div className="mb-4 space-y-4">
        <Feature
          title="SSH bastion"
          part="bastion"
          value={config.bastion?.enabled ? "on" : "off"}
          modes={[
            { value: "off", label: "Off", about: texts.off },
            { value: "on", label: "On", about: texts.on },
          ]}
          onChange={(c, v) => turn(c, "bastion", v === "on")}
        >
        </Feature>
        {onFirewall && <Live />}
        <Section config={config} part={{ key: "bastion", title: "Settings", fields: settings }} />
      </div>
      <CollectionPage
        part
        name="sshServers"
        minor
        noun="SSH server"
        title="Servers"
        empty="No servers yet."
        fresh={() => ({ name: "", address: "" })}
        columns={[
          nameColumn,
          { head: "Address", cell: (i) => <span className="font-mono">{`${i.address}${i.port ? ` port ${i.port}` : ""}`}</span> },
          { head: "Users", cell: (i) => <Words of={i.users} any="nobody" /> },
          { head: "Remote username", cell: (i) => <>{String(i.login ?? "same username")} {i.password ? <Tag>password</Tag> : <Tag>key</Tag>}</> },
          { head: "", cell: (i) => (i.record ? <Tag>recorded</Tag> : i.tunnel ? <Tag>ssh -J</Tag> : null) },
        ]}
        fields={serverFields}
      />
      <div className="mt-4">
        {onFirewall && <Recordings />}
      </div>
    </>
  );
}
