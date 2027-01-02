import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { Download, Play } from "lucide-react";
import { useState } from "react";
import { client, take, useAction, useDraft } from "../api";
import { Feature, turn } from "../feature";
import { CollectionPage, Words } from "../collection";
import type { Field } from "../form";
import { castAt, Player } from "../player";
import { timeRanges } from "../policy";
import { bytes, Button, Cell, duration, IconButton, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { descriptionField, nameColumn, nameField, names } from "./collections";
import { fixedObjects, people } from "../objects";
import { live as onFirewall } from "../scope";
import { Select } from "../picker";
import { Section } from "./system";


const settings: Field[] = [
  { key: "from", label: "Zones that may connect", type: "list", only: true, options: names("zones") },
  { key: "sources", label: "Only these addresses", type: "list", only: true, options: names("addresses"), help: "Address objects. Empty means any address in those zones" },
  { key: "port", label: "Port", type: "number", placeholder: "2222" },
  { key: "idleMinutes", label: "End a session after so many minutes without traffic", type: "number", placeholder: "never" },
  { key: "recordingDays", label: "Days to keep recordings", type: "number", placeholder: "90" },
];

const serverFields: Field[] = [
  nameField,
  { ...descriptionField, help: "Users see this when they choose a server" },
  { key: "address", label: "Address", net: {}, options: fixedObjects, help: "Host name or IP address" },
  { key: "port", label: "Port", type: "number", placeholder: "22" },
  { key: "users", label: "Who may use it", type: "list", only: true, options: people, help: "Users and groups. Empty means nobody" },
  { key: "login", label: "Account on the server", placeholder: "the name of the user" },
  { key: "password", label: "Password of that account", type: "password", help: "Users never see it. Leave it empty if the server knows the key of the bastion, which is safer" },
  { key: "hostKey", label: "Key of the server", placeholder: "ssh-ed25519 AAAA…", help: "Empty means the one it shows at the first connection. The bastion refuses any other key after that" },
  { key: "record", label: "Record what appears on the screen", type: "check", show: (i) => !i.tunnel, help: "Tell the people who use it. Copied files are not recorded" },
  { key: "portal", label: "Also show it on the SSL VPN portal", type: "check", help: "As a terminal in the browser. This works while the bastion is off, too" },
  { key: "tunnel", label: "Also let them pass through with ssh -J", type: "check", show: (i) => !i.record && !i.approval, help: "They then need their own account on the server, and the firewall cannot see what happens there" },
  { key: "certificate", label: "Sign in with an SSH certificate", type: "check", show: (i) => !i.password, help: "Made for each connection, ends after minutes and names the user. The server has to trust the authority of the bastion" },
  { key: "approval", label: "Require approval of each session", type: "check", show: (i) => !i.tunnel, help: "The user waits until another administrator approves the session on this page" },
  { key: "during", label: "Time ranges", type: "list", only: true, any: "Always", options: timeRanges, help: "Open sessions end with the time range" },
  { key: "disabled", label: "Turn off without deleting", type: "check" },
];

const kinds = { shell: "shell", command: "command", files: "file transfer", tunnel: "passing through" };

type Request = { id: string; user: string; address: string; server: string; kind: keyof typeof kinds; command?: string; asked: string };
const lengths = [
  { value: "", label: "This session" },
  ...[["30", "30 minutes"], ["60", "1 hour"], ["240", "4 hours"], ["480", "8 hours"]].map(([value, label]) => ({ value: value!, label: label! })),
];

/** Users who wait until somebody approves their session. */
function Requests({ list }: { list: Request[] }) {
  const [time, setTime] = useState<Record<string, string>>({});
  const decide = useAction(({ id, approve }: { id: string; approve: boolean }) =>
    take(client.PUT("/status/bastion/requests/{id}", { params: { path: { id } }, body: { approve, ...(approve && time[id] ? { minutes: Number(time[id]) } : {}) } })),
  );
  return (
    <>
      {decide.error && <Notice tone="bad">{decide.error.message}</Notice>}
      {list.length > 0 && (
        <Panel title="Pending approvals">
          <Table head={["User", "From", "Server", "Type", "Requested", "Approve for", ""]} empty="">
            {list.map((x) => (
              <tr key={x.id}>
                <Cell>{x.user}</Cell>
                <Cell className="font-mono">{x.address}</Cell>
                <Cell>{x.server}</Cell>
                <Cell>
                  {kinds[x.kind]}
                  {x.command && <p className="mt-1 max-w-sm font-mono text-xs break-all text-soft">{x.command}</p>}
                </Cell>
                <Cell className="whitespace-nowrap">{when(x.asked)}</Cell>
                <Cell className="py-1">
                  <Select label={`Time for ${x.user} on ${x.server}`} value={time[x.id] ?? ""} options={lengths} onChange={(v) => setTime({ ...time, [x.id]: v })} />
                </Cell>
                <Cell className="w-0 py-1">
                  <div className="flex gap-2">
                    <Button disabled={decide.isPending} onClick={() => decide.mutate({ id: x.id, approve: true })}>
                      Approve
                    </Button>
                    <Button look="danger" disabled={decide.isPending} onClick={() => decide.mutate({ id: x.id, approve: false })}>
                      Deny
                    </Button>
                  </div>
                </Cell>
              </tr>
            ))}
          </Table>
        </Panel>
      )}
    </>
  );
}

function Live() {
  const [watching, setWatching] = useState<{ id: string; title: string }>();
  const s = useQuery({ queryKey: ["bastion"], queryFn: () => take(client.GET("/status/bastion")), refetchInterval: 5000, enabled: onFirewall });
  const end = useAction((id: string) => take(client.DELETE("/status/bastion/sessions/{id}", { params: { path: { id } } })));
  const forget = useAction((name: string) => take(client.DELETE("/status/bastion/host-keys/{name}", { params: { path: { name } } })));
  const config = useDraft().data?.config;
  const port = config?.bastion?.port ?? 2222;
  const error = s.error ?? end.error ?? forget.error;
  if (!s.data?.enabled && !s.data?.publicKey) return error ? <Notice tone="bad">{error.message}</Notice> : null;
  return (
    <>
      {error && <Notice tone="bad">{error.message}</Notice>}
      {s.data.enabled && !s.data.running && <Notice tone="bad">The bastion does not answer. Nobody can connect to it now.</Notice>}
      <Requests list={s.data.requests ?? []} />
      {watching && <Player live {...watching} onClose={() => setWatching(undefined)} />}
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
            <dt className="text-soft">Fingerprint that people see the first time</dt>
            <dd className="mt-1 font-mono break-all">{s.data.fingerprint}</dd>
          </div>
          <div>
            <dt className="text-soft">Key of the bastion. Add this line to ~/.ssh/authorized_keys of the account on each server</dt>
            <dd className="mt-1 font-mono break-all">{s.data.publicKey}</dd>
          </div>
          {(config?.sshServers ?? []).some((x) => x.certificate) && (
            <div>
              <dt className="text-soft">Certificate authority of the bastion. Save this line on each server that accepts certificates, and name the file with TrustedUserCAKeys in sshd_config</dt>
              <dd className="mt-1 font-mono break-all">{s.data.authority}</dd>
            </div>
          )}
        </dl>
      </Panel>
      <Panel title="Connected now">
        <Table sorts head={["User", "From", "Server", "What", "Since", ""]} empty="Nobody is connected.">
          {s.data.sessions.map((x) => (
            <tr key={x.id}>
              <Cell>{x.user}</Cell>
              <Cell className="font-mono">{x.address}</Cell>
              <Cell>{x.server}</Cell>
              <Cell>
                {kinds[x.kind]} {x.recorded && <Tag>recorded</Tag>} {x.portal && <Tag>SSL VPN</Tag>}
                {x.command && <p className="mt-1 max-w-sm truncate font-mono text-xs text-soft">{x.command}</p>}
              </Cell>
              <Cell sort={x.started} className="whitespace-nowrap">
                {when(x.started)}
                {x.until && <p className="text-xs text-soft">until {when(x.until)}</p>}
              </Cell>
              <Cell className="w-0 py-1">
                <div className="flex justify-end gap-2">
                  {x.recorded && <Button onClick={() => setWatching({ id: x.id, title: `${x.user} on ${x.server}` })}>Watch</Button>}
                  <Button look="danger" disabled={end.isPending} onClick={() => end.mutate(x.id)}>
                    Disconnect
                  </Button>
                </div>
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
  const [playing, setPlaying] = useState<{ id: string; title: string }>();
  if (!list.data?.length) return list.error ? <Notice tone="bad">{list.error.message}</Notice> : null;
  return (
    <Panel title="Recordings" about="Playing or downloading one is noted in the audit record">
      {playing && <Player {...playing} onClose={() => setPlaying(undefined)} />}
      <Table sorts head={["User", "Server", "Command", "Started", "Length", "Size", ""]} empty="">
        {list.data.map((r) => (
          <tr key={r.id}>
            <Cell>{r.user}</Cell>
            <Cell>{r.server}</Cell>
            <Cell className="max-w-xs truncate font-mono">{r.command ?? "—"}</Cell>
            <Cell sort={r.started} className="whitespace-nowrap">{when(r.started)}</Cell>
            <Cell sort={r.seconds} className="whitespace-nowrap">{r.seconds < 60 ? `${r.seconds} s` : duration(r.seconds)}</Cell>
            <Cell sort={r.size} className="whitespace-nowrap">{bytes(r.size)}</Cell>
            <Cell className="w-0 py-1">
              <div className="flex justify-end gap-1">
              <IconButton label={`Play the recording of ${r.user} on ${r.server}`} onClick={() => setPlaying({ id: r.id, title: `${r.user} on ${r.server}, ${when(r.started)}` })}>
                <Play size={16} />
              </IconButton>
              <a className="az-iconbtn" aria-label={`Download the recording of ${r.user} on ${r.server}`} title="Download" href={castAt(r.id)} download={`${r.server}-${r.id}.cast`}>
                <Download size={16} />
              </a>
              </div>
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
      <PageHead title="SSH bastion" about="A jump host to servers inside. People never see the password or key of a server." />
      <div className="mb-4 space-y-4">
        <Feature
          title="SSH bastion"
          part="bastion"
          value={config.bastion?.enabled ? "on" : "off"}
          modes={[
            { value: "off", label: "Off", about: "Nobody can connect, and nothing runs." },
            { value: "on", label: "On", about: `People connect with SSH to port ${config.bastion?.port ?? 2222} of this firewall and go on to the servers below.` },
          ]}
          onChange={(c, v) => turn(c, "bastion", v === "on")}
        >
          <p className="text-sm text-soft">
            Then choose the zones that may connect, add servers and say who may use them. People sign in with their <Link to="/users">user</Link> of this firewall.
          </p>
        </Feature>
        {onFirewall && <Live />}
        <Section config={config} part={{ key: "bastion", title: "Settings", fields: settings }} />
      </div>
      <CollectionPage
        part
        name="sshServers"
        minor
        noun="server"
        title="Servers"
        empty="No servers yet."
        fresh={() => ({ name: "", address: "" })}
        columns={[
          nameColumn,
          { head: "Address", cell: (i) => <span className="font-mono">{`${i.address}${i.port ? ` port ${i.port}` : ""}`}</span> },
          { head: "Who", cell: (i) => <Words of={i.users} any="nobody" /> },
          { head: "Account", cell: (i) => <>{String(i.login ?? "same name")} {i.password ? <Tag>password</Tag> : i.certificate ? <Tag>certificate</Tag> : <Tag>key</Tag>}</> },
          { head: "", cell: (i) => <div className="flex flex-wrap gap-1">{i.record ? <Tag>recorded</Tag> : null}{i.tunnel ? <Tag>ssh -J</Tag> : null}{i.approval ? <Tag>approval</Tag> : null}{i.portal ? <Tag>SSL VPN</Tag> : null}</div> },
        ]}
        fields={serverFields}
      />
      <div className="mt-4">
        {onFirewall && <Recordings />}
      </div>
    </>
  );
}
