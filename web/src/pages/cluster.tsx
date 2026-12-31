import { Copy, Plus } from "lucide-react";
import { type FormEvent, type ReactNode, useState } from "react";
import { type Config, client, samePath, take, useAction, useCluster, useEditWhole, useInterfaces, useRights, useWholeDraft } from "../api";
import { Words } from "../collection";
import { Editor, type Field, Input, type Item } from "../form";
import { scope } from "../scope";
import { Button, Cell, Dialog, Notice, PageHead, Panel, Table, Tag, when } from "../ui";

type Settings = NonNullable<Config["cluster"]>;
type Member = NonNullable<ReturnType<typeof useCluster>["data"]>["members"][number];

const submit = (f: () => void) => (e: FormEvent) => {
  e.preventDefault();
  f();
};

function NameInput({ value, onChange, placeholder, help }: { value: string; onChange: (v: string) => void; placeholder: string; help: string }) {
  return (
    <div>
      <label htmlFor="member" className="mb-2 block text-sm font-medium text-ink-2">
        Name
      </label>
      <input id="member" className="field" autoComplete="off" value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} />
      <p className="mt-1.5 text-xs text-soft">{help}</p>
    </div>
  );
}

function Create() {
  const draft = useWholeDraft();
  const ports = useInterfaces();
  const [name, setName] = useState("");
  const [item, setItem] = useState<Item>({});
  const create = useAction(() => take(client.POST("/cluster", { body: { name, link: String(item.link) } })));
  if (!draft.data) return null;
  const used = new Set(draft.data.config.zones.flatMap((z) => z.interfaces));
  const link: Field = {
    key: "link",
    label: "Network port with the cable to the other firewall",
    type: "choice",
    none: "Choose a port",
    options: (c) => c.interfaces.filter((i) => i.type === "ethernet" && !used.has(i.name)).map((i) => ({ value: i.name, label: ports.data?.some((p) => p.name === i.name && p.up) ? `${i.name}, connected` : i.name })),
    help: "It is for the two firewalls only, so it must not be in a zone",
  };
  return (
    <Panel title="Make a cluster with this firewall">
      <form className="space-y-5 p-5" onSubmit={submit(() => create.mutate(undefined))}>
        <p>This firewall becomes the first member and keeps its configuration. The second one gets the same. This works at once, without a commit.</p>
        {create.error && <Notice tone="bad">{create.error.message}</Notice>}
        <NameInput value={name} onChange={setName} placeholder="fw-1" help="Name for this firewall in the cluster" />
        <Input field={link} item={item} config={draft.data.config} onChange={(v) => setItem({ link: v })} />
        <div className="flex justify-end">
          <Button look="main" type="submit" disabled={!name || !item.link || create.isPending}>
            Make the cluster
          </Button>
        </div>
      </form>
    </Panel>
  );
}

function Join() {
  const [code, setCode] = useState("");
  const join = useAction(() => take(client.POST("/cluster/join", { body: { code } })));
  return (
    <Panel title="Join the cluster of another firewall">
      <form className="space-y-5 p-5" onSubmit={submit(() => join.mutate(undefined))}>
        <p>Connect the cable first. On the other firewall, open Cluster and add a member, then paste the code it shows.</p>
        <Notice tone="warn">The configuration of the cluster replaces the one of this firewall, including the users. This works at once. The old one stays in the history.</Notice>
        {join.error && <Notice tone="bad">{join.error.message}</Notice>}
        <div>
          <label htmlFor="code" className="mb-2 block text-sm font-medium text-ink-2">
            Code from the other firewall
          </label>
          <input id="code" className="field font-mono" autoComplete="off" value={code} onChange={(e) => setCode(e.target.value)} />
        </div>
        <div className="flex justify-end">
          <Button look="main" type="submit" disabled={!code.trim() || join.isPending}>
            {join.isPending ? "Joining…" : "Join"}
          </Button>
        </div>
      </form>
    </Panel>
  );
}

function Invite({ onClose, name: given = "" }: { onClose: () => void; name?: string }) {
  const [name, setName] = useState(given);
  const [copied, setCopied] = useState(false);
  const invite = useAction(() => take(client.POST("/cluster/invitations", { body: { name } })));
  const code = invite.data?.code;
  return (
    <Dialog title={given ? `New code for ${given}` : "Add the second firewall"} onClose={onClose}>
      {code ? (
        <div className="space-y-5">
          <p>Connect the cable between the two. On the other firewall, open Cluster and paste this code, or type it in the command line as shown. It works once, until {when(invite.data?.expires ?? "")}.</p>
          <p data-private className="rounded-md border border-line bg-panel p-3 font-mono text-sm break-all select-all">cluster join {code}</p>
          <div className="flex justify-end gap-2">
            <Button onClick={() => void navigator.clipboard?.writeText(code).then(() => setCopied(true), () => {})}>
              <Copy size={16} /> {copied ? "Copied" : "Copy the code"}
            </Button>
            <Button look="main" onClick={onClose}>
              Done
            </Button>
          </div>
        </div>
      ) : (
        <form className="space-y-5" onSubmit={submit(() => invite.mutate(undefined))}>
          {invite.error && <Notice tone="bad">{invite.error.message}</Notice>}
          <p>The other firewall needs network ports with the same names and the same software version.</p>
          <NameInput value={name} onChange={setName} placeholder="fw-2" help="Letters, digits, dashes and underscores" />
          <div className="flex justify-end">
            <Button look="main" type="submit" disabled={!name || invite.isPending}>
              Make a code
            </Button>
          </div>
        </form>
      )}
    </Dialog>
  );
}

function Confirm({ title, action, run, onClose, children }: { title: string; action: string; run: () => Promise<unknown>; onClose: () => void; children: ReactNode }) {
  const act = useAction(run);
  return (
    <Dialog title={title} onClose={onClose}>
      <div className="space-y-5">
        <p>{children}</p>
        {act.error && <Notice tone="bad">{act.error.message}</Notice>}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="danger" disabled={act.isPending} onClick={() => act.mutate(undefined, { onSuccess: onClose })}>
            {action}
          </Button>
        </div>
      </div>
    </Dialog>
  );
}

const leave = () => take(client.POST("/cluster/leave"));

function State({ m }: { m: Member }) {
  if (!m.online) return <Tag tone="bad">offline</Tag>;
  if (m.refused || m.fault) return <Tag tone="bad">problem</Tag>;
  if (m.standby) return <Tag tone="warn">standby</Tag>;
  if (!m.inSync) return <Tag tone="warn">updating</Tag>;
  return <Tag tone="good">{m.active.length ? "working" : "ready"}</Tag>;
}

const memberFields: Field[] = [
  {
    key: "interfaces",
    label: "Interfaces it serves while both work",
    type: "list",
    only: true,
    options: (c) => c.interfaces.filter((i) => i.name !== c.cluster?.link).map((i) => ({ value: i.name })),
    help: "What no member has belongs to the first one. Give each member some for active/active, or leave this empty for active/backup",
  },
  {
    key: "addresses",
    label: "Single addresses it has while both work",
    type: "list",
    placeholder: "203.0.113.3/24",
    help: "One of several addresses on an interface, so that both members can use the same internet line",
  },
];

const failback: Field = {
  key: "failback",
  label: "When a member returns",
  type: "choice",
  none: "Automatic: take work back only in active/active",
  options: () => [
    { value: "yes", label: "It takes its work back" },
    { value: "no", label: "The other one keeps the work" },
  ],
};

function Members({ settings }: { settings: Settings }) {
  const status = useCluster();
  const draft = useWholeDraft();
  const edit = useEditWhole();
  const { operate, manage } = useRights();
  const [invite, setInvite] = useState<string | null>(null);
  const [edited, setEdited] = useState<Item | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const [ending, setEnding] = useState(false);
  const standby = useAction((m: Member) => take(client.PUT("/cluster/members/{name}/standby", { params: { path: { name: m.name } }, body: { standby: !m.standby } })));
  if (!draft.data || !status.data) return null;
  const { config, problems, changes } = draft.data;
  const members = settings.members ?? [];
  const both = members.length > 1;
  const shared = members[1]?.interfaces?.length || members[1]?.addresses?.length;
  const change = (f: (c: Settings) => void) => edit.mutateAsync((c) => c.cluster && f(c.cluster));
  return (
    <div className="space-y-5">
      {status.data.problem && <Notice tone="warn">{status.data.problem}</Notice>}
      {[standby.error, edit.error].map((e) => e && <Notice key={e.message} tone="bad">{e.message}</Notice>)}
      {problems
        .filter((p) => p.path[0] === "cluster")
        .map((p) => (
          <Notice key={p.path.join() + p.message} tone="bad">
            {p.path.slice(1).join(" › ")}: {p.message}
          </Notice>
        ))}
      <Panel title={both ? (shared ? "Members, active/active" : "Members, active/backup") : "Members"}>
        <Table head={["Name", "State", "Serves now", "Own work", ""]} empty="No members.">
          {members.map((m, n) => {
            const s = status.data.members.find((x) => x.name === m.name);
            return (
              <tr key={m.name}>
                <Cell>
                  <span className="font-medium">{m.name}</span>
                  <p className="text-xs text-soft">{[status.data.self === m.name && "this firewall", s?.softwareVersion].filter(Boolean).join(", ")}</p>
                  {changes.some((x) => samePath(x.path, ["cluster", "members", m.name])) && <Tag tone="warn">edited</Tag>}
                </Cell>
                <Cell>
                  {s && <State m={s} />}
                  {[s?.refused, s?.fault, s?.failedPorts.length ? `No connection on ${s.failedPorts.join(", ")}` : ""].filter(Boolean).map((x) => (
                    <p key={x} className="mt-1 max-w-md text-xs text-bad">
                      {x}
                    </p>
                  ))}
                </Cell>
                <Cell>
                  <Words of={s?.active} any="nothing" />
                </Cell>
                <Cell>
                  <Words of={[...(m.interfaces ?? []), ...(m.addresses ?? [])]} any={n === 0 ? "everything else" : "none"} />
                </Cell>
                <Cell className="w-0 py-1">
                  <div className="flex justify-end gap-1">
                    {operate && both && (
                      <>
                        <Button look="quiet" onClick={() => setEdited(m as Item)}>
                          Work
                        </Button>
                        <Button look="quiet" disabled={!s?.online || standby.isPending} onClick={() => s && standby.mutate(s)}>
                          {s?.standby ? "End standby" : "Standby"}
                        </Button>
                      </>
                    )}
                    {manage && both && (
                      <>
                        {status.data.self !== m.name && (
                          <Button look="quiet" onClick={() => setInvite(m.name)}>
                            Replace
                          </Button>
                        )}
                        <Button look="quiet" onClick={() => setRemoving(m.name)}>
                          Remove
                        </Button>
                      </>
                    )}
                  </div>
                </Cell>
              </tr>
            );
          })}
        </Table>
        <p className="border-t border-line px-5 py-4 text-xs text-soft">
          The cable is on <span className="font-mono">{settings.link}</span>. Standby takes the work away from a member before an update or repair, until it restarts.
        </p>
      </Panel>
      {both && (
        <Panel title="Taking work back">
          <div className="p-5">
            <Input
              field={failback}
              item={{ failback: settings.failback == null ? "" : settings.failback ? "yes" : "no" }}
              config={config}
              disabled={!operate}
              onChange={(v) => void change((c) => void (c.failback = v ? v === "yes" : undefined)).catch(() => {})}
            />
          </div>
        </Panel>
      )}
      {manage && !both && (
        <div className="flex flex-wrap gap-2">
          <Button look="main" onClick={() => setInvite("")}>
            <Plus size={16} /> Add the second firewall
          </Button>
          <Button onClick={() => setEnding(true)}>End the cluster</Button>
        </div>
      )}
      {invite !== null && <Invite name={invite} onClose={() => setInvite(null)} />}
      {edited && (
        <Editor
          title={`Work of ${String(edited.name)}`}
          fields={memberFields}
          initial={edited}
          config={config}
          onClose={() => setEdited(null)}
          onSave={(item) =>
            change((c) => {
              const m = c.members?.find((x) => x.name === edited.name);
              if (m) Object.assign(m, { interfaces: item.interfaces, addresses: item.addresses });
            })
          }
        />
      )}
      {removing && (
        <Confirm
          title={`Remove ${removing} from the cluster?`}
          action="Remove"
          onClose={() => setRemoving(null)}
          run={() => take(client.DELETE("/cluster/members/{name}", { params: { path: { name: removing } } }))}
        >
          The other member takes over its work, and {removing} gives up all addresses. This works at once, without a commit.
        </Confirm>
      )}
      {ending && (
        <Confirm title="End the cluster?" action="End the cluster" onClose={() => setEnding(false)} run={leave}>
          This firewall works by itself from then on, with the same addresses. This works at once, without a commit.
        </Confirm>
      )}
    </div>
  );
}

function Removed() {
  const { manage } = useRights();
  const [asking, setAsking] = useState(false);
  return (
    <div className="space-y-5">
      <Notice tone="warn">This firewall was removed from the cluster. It has the configuration of the cluster and serves none of its addresses.</Notice>
      {manage && (
        <Button look="danger" onClick={() => setAsking(true)}>
          Work alone again
        </Button>
      )}
      {asking && (
        <Confirm title="Let this firewall work alone?" action="Work alone" onClose={() => setAsking(false)} run={leave}>
          It uses the same addresses as the cluster from then on. Disconnect it from the network first, or both answer for them.
        </Confirm>
      )}
    </div>
  );
}

export function Cluster() {
  const status = useCluster();
  const draft = useWholeDraft();
  const { manage } = useRights();
  const settings = draft.data?.config.cluster;
  return (
    <>
      <PageHead title="Cluster" about="High availability (HA): two firewalls that work as one. When one fails, the other takes over its addresses, connections and work." />
      {status.error && <Notice tone="bad">{status.error.message}</Notice>}
      {!status.data || !draft.data ? (
        !status.error && <p className="text-soft">Loading…</p>
      ) : status.data.removed ? (
        <Removed />
      ) : status.data.members.length > 0 && settings ? (
        <Members settings={settings} />
      ) : manage && scope.kind === "own" ? (
        <div className="grid items-start gap-5 xl:grid-cols-2">
          <Create />
          <Join />
        </div>
      ) : (
        <p className="text-soft">This firewall is not in a cluster.</p>
      )}
    </>
  );
}
