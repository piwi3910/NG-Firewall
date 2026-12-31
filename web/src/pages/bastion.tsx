import { useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { type FormEvent, useState } from "react";
import { type Config, base, client, samePath, take, useAction, useDraft, useEdit } from "../api";
import { CollectionPage, Words } from "../collection";
import { type Field, Input, type Item } from "../form";
import { bytes, Button, Cell, duration, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { descriptionField, nameColumn, nameField, names } from "./collections";
import { fixedObjects } from "../objects";
import { live as onFirewall } from "../scope";

const people = (c: Config) => [...c.groups, ...c.users].map((x) => ({ value: x.name }));

const settings: Field[] = [
  { key: "enabled", label: "Run the bastion", type: "check" },
  { key: "from", label: "Zones that may connect", type: "list", only: true, options: names("zones") },
  { key: "sources", label: "Only these addresses", type: "list", only: true, options: names("addresses"), help: "Address objects. Empty means any address in those zones" },
  { key: "port", label: "Port", type: "number", placeholder: "2222" },
  { key: "idleMinutes", label: "End a session after so many minutes without traffic", type: "number", placeholder: "never" },
  { key: "recordingDays", label: "Days to keep recordings", type: "number", placeholder: "90" },
];

const serverFields: Field[] = [
  nameField,
  { ...descriptionField, help: "Users see this when they choose a server" },
  { key: "address", label: "Address", options: fixedObjects, help: "Host name or IP address" },
  { key: "port", label: "Port", type: "number", placeholder: "22" },
  { key: "users", label: "Who may use it", type: "list", only: true, options: people, help: "Users and groups. Empty means nobody" },
  { key: "login", label: "Account on the server", placeholder: "the name of the user" },
  { key: "password", label: "Password of that account", type: "password", help: "Users never see it. Leave it empty if the server knows the key of the bastion, which is safer" },
  { key: "hostKey", label: "Key of the server", placeholder: "ssh-ed25519 AAAA…", help: "Empty means the one it shows at the first connection. The bastion refuses any other key after that" },
  { key: "record", label: "Record what appears on the screen", type: "check", show: (i) => !i.tunnel, help: "Tell the people who use it. Copied files are not recorded" },
  { key: "tunnel", label: "Also let them pass through with ssh -J", type: "check", show: (i) => !i.record, help: "They then need their own account on the server, and the firewall cannot see what happens there" },
  { key: "disabled", label: "Turn off without deleting", type: "check" },
];

const kinds = { shell: "shell", command: "command", files: "file transfer", tunnel: "passing through" };

function Settings() {
  const { data } = useDraft();
  const edit = useEdit();
  const [item, setItem] = useState<Item | null>(null);
  if (!data) return null;
  const now = item ?? ((data.config.bastion ?? {}) as Item);
  const save = (e: FormEvent) => {
    e.preventDefault();
    const kept = Object.fromEntries(Object.entries(now).filter(([, v]) => v !== "" && v !== undefined));
    void edit.mutateAsync((c) => void (c.bastion = kept)).then(() => setItem(null), () => {});
  };
  return (
    <Panel title="Settings">
      <form className="max-w-2xl space-y-5 p-5" onSubmit={save}>
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        {settings.map((f) => (
          <Input
            key={f.key}
            field={f}
            item={now}
            config={data.config}
            onChange={(v) => setItem({ ...now, [f.key]: v })}
            problems={data.problems.filter((p) => samePath(p.path, ["bastion", f.key])).map((p) => p.message)}
          />
        ))}
        <div className="flex justify-end gap-2">
          {item && <Button onClick={() => setItem(null)}>Undo</Button>}
          <Button look="main" type="submit" disabled={!item || edit.isPending}>
            Save to draft
          </Button>
        </div>
      </form>
    </Panel>
  );
}

function Live() {
  const s = useQuery({ queryKey: ["bastion"], queryFn: () => take(client.GET("/status/bastion")), refetchInterval: 5000, enabled: onFirewall });
  const end = useAction((id: string) => take(client.DELETE("/status/bastion/sessions/{id}", { params: { path: { id } } })));
  const forget = useAction((name: string) => take(client.DELETE("/status/bastion/host-keys/{name}", { params: { path: { name } } })));
  const port = useDraft().data?.config.bastion?.port ?? 2222;
  const error = s.error ?? end.error ?? forget.error;
  if (!s.data?.enabled) return error ? <Notice tone="bad">{error.message}</Notice> : null;
  return (
    <>
      {error && <Notice tone="bad">{error.message}</Notice>}
      {!s.data.running && <Notice tone="bad">The bastion does not answer. Nobody can connect to it now.</Notice>}
      <Panel title="Connect">
        <dl className="space-y-4 p-5 text-sm">
          <div>
            <dt className="text-soft">Choose from a list of servers, or go to one at once</dt>
            <dd className="mt-1 space-y-1 font-mono break-all">
              <p>{`ssh -p ${port} user@${location.hostname}`}</p>
              <p>{`ssh -p ${port} user+server@${location.hostname}`}</p>
            </dd>
          </div>
          <div>
            <dt className="text-soft">Fingerprint that people see the first time</dt>
            <dd className="mt-1 font-mono break-all">{s.data.fingerprint}</dd>
          </div>
          <div>
            <dt className="text-soft">Key of the bastion. Add this line to ~/.ssh/authorized_keys of the account on each server</dt>
            <dd className="mt-1 font-mono break-all">{s.data.publicKey}</dd>
          </div>
        </dl>
      </Panel>
      <Panel title="Connected now">
        <Table head={["User", "From", "Server", "What", "Since", ""]} empty="Nobody is connected.">
          {s.data.sessions.map((x) => (
            <tr key={x.id}>
              <Cell>{x.user}</Cell>
              <Cell className="font-mono">{x.address}</Cell>
              <Cell>{x.server}</Cell>
              <Cell>
                {kinds[x.kind]} {x.recorded && <Tag>recorded</Tag>}
                {x.command && <p className="mt-1 max-w-sm truncate font-mono text-xs text-soft">{x.command}</p>}
              </Cell>
              <Cell className="whitespace-nowrap">{when(x.started)}</Cell>
              <Cell className="w-0 py-1">
                <Button look="danger" disabled={end.isPending} onClick={() => end.mutate(x.id)}>
                  End
                </Button>
              </Cell>
            </tr>
          ))}
        </Table>
      </Panel>
      {s.data.hostKeys.length > 0 && (
        <Panel title="Remembered server keys">
          <Table head={["Server", "Address", "Fingerprint", ""]} empty="">
            {s.data.hostKeys.map((k) => (
              <tr key={k.server}>
                <Cell>{k.server}</Cell>
                <Cell className="font-mono">{k.address}</Cell>
                <Cell className="font-mono break-all">{k.fingerprint}</Cell>
                <Cell className="w-0 py-1">
                  <Button look="quiet" title="Only after the server was installed again" disabled={forget.isPending} onClick={() => forget.mutate(k.server)}>
                    Forget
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
    <Panel title="Recordings">
      <p className="px-5 py-4 text-sm text-soft">Play a downloaded file with asciinema. Opening one is noted in the audit record.</p>
      <Table head={["User", "Server", "Command", "Started", "Length", "Size", ""]} empty="">
        {list.data.map((r) => (
          <tr key={r.id}>
            <Cell>{r.user}</Cell>
            <Cell>{r.server}</Cell>
            <Cell className="max-w-xs truncate font-mono">{r.command ?? "—"}</Cell>
            <Cell className="whitespace-nowrap">{when(r.started)}</Cell>
            <Cell className="whitespace-nowrap">{r.seconds < 60 ? `${r.seconds} s` : duration(r.seconds)}</Cell>
            <Cell className="whitespace-nowrap">{bytes(r.size)}</Cell>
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
  return (
    <>
      <PageHead title="SSH bastion" about="One place to sign in with SSH and go on to the servers inside. People use their own account of this firewall, and never see the password or key of a server." />
      <div className="mb-10 space-y-5">
        {onFirewall && <Live />}
        <Settings />
      </div>
      <CollectionPage
        name="sshServers"
        minor
        noun="server"
        title="Servers"
        about="What people can reach through the bastion."
        empty="No servers yet."
        fresh={() => ({ name: "", address: "" })}
        columns={[
          nameColumn,
          { head: "Address", cell: (i) => <span className="font-mono">{`${i.address}${i.port ? ` port ${i.port}` : ""}`}</span> },
          { head: "Who", cell: (i) => <Words of={i.users} any="nobody" /> },
          { head: "Account", cell: (i) => <>{String(i.login ?? "same name")} {i.password ? <Tag>password</Tag> : <Tag>key</Tag>}</> },
          { head: "", cell: (i) => (i.record ? <Tag>recorded</Tag> : i.tunnel ? <Tag>ssh -J</Tag> : null) },
        ]}
        fields={serverFields}
      />
      <div className="mt-10">
        {onFirewall && <Recordings />}
      </div>
    </>
  );
}
