import { Copy, Eye, Plus } from "lucide-react";
import { type ReactNode, useState } from "react";
import { type Config, client, samePath, take, useAction, useCentral, useEditWhole, useRights, useWholeDraft } from "../api";
import { useGlobal } from "../central";
import { Changes } from "../commit";
import { Words } from "../collection";
import { choices, Editor, type Field, Input, type Item } from "../form";
import { propose } from "../propose";
import { enter, scope } from "../scope";
import { Button, Cell, Dialog, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { texts } from "../texts/central";
import { Help } from "../help";

type Central = NonNullable<Config["central"]>;
type Firewall = NonNullable<ReturnType<typeof useCentral>["data"]>["firewalls"][number];

const addresses: Field = {
  key: "addresses",
  label: "Management address",
  type: "list",
  placeholder: "central.example.com or 203.0.113.5",
  help: texts.addresses,
};

const serverRole: Field = {
  key: "serverRole",
  label: "Maximum role from the central server",
  type: "choice",
  none: "Administrator",
  options: choices("operator", "viewer"),
  help: texts.serverRole,
};

/** Edits a part of the central settings in the draft. */
function useCentralEdit() {
  const edit = useEditWhole();
  return { ...edit, change: (f: (c: Central) => void) => edit.mutateAsync((c) => f((c.central ??= {}))) };
}

function StartServer() {
  const { change, error, isPending } = useCentralEdit();
  const draft = useWholeDraft();
  const [item, setItem] = useState<Item>({});
  if (!draft.data) return null;
  return (
    <Panel title="Enable central management server">
      <form
        className="space-y-4 p-4"
        onSubmit={(e) => {
          e.preventDefault();
          void change((c) => Object.assign(c, { role: "server", addresses: item.addresses })).catch(() => {});
        }}
      >
        <p>This firewall becomes the central server. The others connect to it, so they can be behind any router. They keep working when it is down.</p>
        {error && <Notice tone="bad">{error.message}</Notice>}
        <Input field={addresses} item={item} config={draft.data.config} onChange={(v) => setItem({ addresses: v })} />
        <div className="flex justify-end">
          <Button look="main" type="submit" disabled={isPending || !(item.addresses as string[] | undefined)?.length}>
            Save to draft
          </Button>
        </div>
      </form>
    </Panel>
  );
}

function Join() {
  const [code, setCode] = useState("");
  const join = useAction(() => take(client.POST("/central/join", { body: { code } })));
  return (
    <Panel title="Join a central management server">
      <form
        className="space-y-4 p-4"
        onSubmit={(e) => {
          e.preventDefault();
          join.mutate(undefined);
        }}
      >
        <p>On the server, open Central management and add a firewall. Paste the code it shows. This works at once, without a commit.</p>
        {join.error && <Notice tone="bad">{join.error.message}</Notice>}
        <div>
          <label htmlFor="code" className="mb-2 block text-sm font-medium text-ink-2">
            Enrollment token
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

function Facts({ of }: { of: [string, ReactNode][] }) {
  return (
    <dl className="grid gap-x-8 gap-y-3 p-4 sm:grid-cols-[max-content_1fr]">
      {of.map(([label, value]) => (
        <div key={label} className="contents">
          <dt className="text-soft">{label}</dt>
          <dd className="min-w-0 break-words max-sm:-mt-2">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function Client() {
  const status = useCentral();
  const { manage } = useRights();
  const [asking, setAsking] = useState(false);
  const [limits, setLimits] = useState(false);
  const draft = useWholeDraft();
  const { change } = useCentralEdit();
  const leave = useAction(() => take(client.POST("/central/leave")));
  const s = status.data?.server;
  if (!s) return <p className="text-soft">Connecting…</p>;
  const global = useGlobal();
  return (
    <div className="space-y-4">
      {leave.error && <Notice tone="bad">{leave.error.message}</Notice>}
      {!s.connected && <Notice tone="warn">The server cannot be reached{s.error ? `: ${s.error}` : ""}. This firewall keeps working with what it has and tries again.</Notice>}
      {s.refused && <Notice tone="bad">Shared configurations not applied: {s.refused}</Notice>}
      <Panel title="Central server">
        <Facts
          of={[
            ["Connection", <Tag tone={s.connected ? "good" : "warn"}>{s.connected ? "connected" : "not connected"}</Tag>],
            ["Address", <span className="font-mono">{s.address ?? "—"}</span>],
            ["Last contact", s.lastContact ? when(s.lastContact) : "—"],
            ["Shared configurations", <Words of={s.shared} any="none" />],
            ["Signed by the server", s.issued ? `${when(s.issued)}, version ${s.version}` : "—"],
            ["State", s.trying ? "Trying new ones. They stay once the server is reached with them" : "In force"],
          ]}
        />
      </Panel>
      <Panel title="Managed settings">
        <Table head={["Setting", "Local value"]} empty="Nothing yet.">
          {global.paths.map((p) => (
            <tr key={p.join(" ")}>
              <Cell className="font-mono">{p.join(" › ")}</Cell>
              <Cell>
                {global.own(p)?.map((c) => (
                  <code key={c} className="block break-all">
                    {c}
                  </code>
                )) ?? "—"}
              </Cell>
            </tr>
          ))}
        </Table>
      </Panel>
      {manage && scope.kind === "own" && (
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => setLimits(true)}>Restrict server permissions</Button>
          <Button look="danger" onClick={() => setAsking(true)}>
            Leave management server
          </Button>
        </div>
      )}
      {limits && draft.data && (
        <Editor
          title="Restrict server permissions"
          fields={[serverRole]}
          initial={{ serverRole: draft.data.config.central?.serverRole }}
          config={draft.data.config}
          onClose={() => setLimits(false)}
          onSave={(item) => change((c) => void (c.serverRole = item.serverRole as Central["serverRole"]))}
        />
      )}
      {asking && (
        <Dialog title="Leave the central server?" onClose={() => setAsking(false)}>
          <p>What the server shared stays in force here and can be changed here from then on. To join again you need a new code. This works at once.</p>
          <div className="mt-4 flex justify-end gap-2">
            <Button onClick={() => setAsking(false)}>Cancel</Button>
            <Button look="danger" disabled={leave.isPending} onClick={() => leave.mutate(undefined, { onSettled: () => setAsking(false) })}>
              Leave
            </Button>
          </div>
        </Dialog>
      )}
    </div>
  );
}

function Invite({ onClose, name: given = "" }: { onClose: () => void; name?: string }) {
  const config = useWholeDraft().data?.config;
  const [typed, setName] = useState<string>();
  const name = typed ?? (given || (config ? propose("central.firewalls", {}, config, config.central?.firewalls?.map((f) => f.name)) : ""));
  const [copied, setCopied] = useState(false);
  const invite = useAction(() => take(client.POST("/central/invitations", { body: { name } })));
  const code = invite.data?.code;
  return (
    <Dialog title={given ? `New enrollment token for ${given}` : "Add a firewall"} onClose={onClose}>
      {code ? (
        <div className="space-y-4">
          <p>On the other firewall, open Central management and paste this code, or type it in the command line as shown. It works once, until {when(invite.data?.expires ?? "")}.</p>
          <p data-private className="rounded-md border border-line bg-panel p-3 font-mono text-sm break-all select-all">central join {code}</p>
          <div className="flex justify-end gap-2">
            {/* Browsers only allow copying on pages with a trusted certificate or not at all. The text can be selected. */}
            <Button onClick={() => void navigator.clipboard?.writeText(code).then(() => setCopied(true), () => {})}>
              <Copy size={16} /> {copied ? "Copied" : "Copy command"}
            </Button>
            <Button look="main" onClick={onClose}>
              Done
            </Button>
          </div>
        </div>
      ) : (
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            invite.mutate(undefined);
          }}
        >
          {invite.error && <Notice tone="bad">{invite.error.message}</Notice>}
          <div>
            <span className="mb-2 flex items-center gap-1.5">
              <label htmlFor="firewall" className="text-sm font-medium text-ink-2">
                Name
              </label>
              <Help form title="Name" about={{ doc: "central-management", text: "Name of the firewall on this server. Letters, digits, dashes and underscores. With the name of an existing firewall, the new one replaces it, for example after a hardware failure." }} />
            </span>
            <input id="firewall" className="field" autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} placeholder="dubai-office" />
          </div>
          <div className="flex justify-end">
            <Button look="main" type="submit" disabled={!name || invite.isPending}>
              Create enrollment token
            </Button>
          </div>
        </form>
      )}
    </Dialog>
  );
}

function Preview({ onClose }: { onClose: () => void }) {
  const preview = useAction(() => take(client.GET("/central/preview")));
  const [asked, setAsked] = useState(false);
  if (!asked) {
    setAsked(true);
    queueMicrotask(() => preview.mutate(undefined));
  }
  return (
    <Dialog side title="Changes per firewall" onClose={onClose}>
      {preview.error && <Notice tone="bad">{preview.error.message}</Notice>}
      {!preview.data && !preview.error && <p className="text-soft">Asking the firewalls…</p>}
      {preview.data?.length === 0 && <p className="text-soft">Nothing. Every firewall already has this.</p>}
      <div className="space-y-4">
        {preview.data?.map((p) => (
          <section key={p.firewall} className="space-y-3">
            <h3 className="font-semibold">{p.firewall}</h3>
            {p.error ? <Notice tone="warn">{p.error}. It gets the change once it is connected and accepts it.</Notice> : <Changes list={p.changes} none="No change." />}
            {p.problems.length > 0 && (
              <Notice tone="bad">
                <p className="font-semibold">Validation failed</p>
                {p.problems.map((x, i) => (
                  <p key={i} className="mt-1">
                    {x.path.join(" › ")}: {x.message}
                  </p>
                ))}
              </Notice>
            )}
          </section>
        ))}
      </div>
    </Dialog>
  );
}

function State({ f }: { f?: Firewall }) {
  if (!f?.connected) return <Tag tone="warn">offline</Tag>;
  if (f.refused) return <Tag tone="bad">rejected</Tag>;
  return f.inSync ? <Tag tone="good">up to date</Tag> : <Tag>syncing</Tag>;
}

const sharedFields: Field[] = [
  { key: "name", label: "Name", help: texts.name },
  { key: "description", label: "Description", help: texts.description },
  { key: "all", label: "Assign to all firewalls", help: texts.all, type: "check" },
  { key: "firewalls", label: "Assigned firewalls", help: texts.firewalls, type: "list", only: true, show: (i) => !i.all, options: (c) => (c.central?.firewalls ?? []).map((f) => ({ value: f.name })) },
  {
    key: "onConflict",
    label: "Conflict resolution",
    type: "choice",
    none: "Enforce: overrides local settings",
    options: () => [{ value: "local", label: "Default: local settings take precedence" }],
    help: texts.onConflict,
  },
  { key: "disabled", label: "Disabled", help: texts.disabled, type: "check" },
];

function Server() {
  const status = useCentral();
  const draft = useWholeDraft();
  const { operate, manage } = useRights();
  const { change, error, isPending } = useCentralEdit();
  const [invite, setInvite] = useState<string | null>(null);
  const [preview, setPreview] = useState(false);
  const [edited, setEdited] = useState<Item | null>(null); // a shared configuration
  const [settings, setSettings] = useState(false);
  if (!draft.data) return null;
  const { config, problems, changes } = draft.data;
  const c = config.central ?? {};
  const firewalls = c.firewalls ?? [];
  const shared = c.shared ?? [];
  const open = config.zones.some((z) => z.access?.includes("central")) || config.policies.some((p) => p.to === "firewall" && p.action === "allow");
  const taken = shared.map((s) => s.name).filter((n) => n !== edited?.name);
  const drop = (name: string) => () => {
    void change((x) => {
      x.firewalls = x.firewalls?.filter((f) => f.name !== name);
      for (const s of x.shared ?? []) s.firewalls = s.firewalls?.filter((n) => n !== name);
    }).catch(() => {});
  };
  return (
    <div className="space-y-4">
      {error && <Notice tone="bad">{error.message}</Notice>}
      {problems
        .filter((p) => p.path[0] === "central")
        .map((p) => (
          <Notice key={p.path.join() + p.message} tone="bad">
            {p.path.slice(1).join(" › ")}: {p.message}
          </Notice>
        ))}
      {!open && <Notice tone="warn">No zone lets the other firewalls in yet. On the Zones page, give the zone they come from access to “central”.</Notice>}
      <Panel title="Firewalls">
        <Table head={["Name", "State", "Last contact", "Software", ""]} empty="No firewalls yet.">
          {firewalls.map((f) => {
            const s = status.data?.firewalls.find((x) => x.name === f.name);
            return (
              <tr key={f.name} className={f.disabled ? "opacity-55" : ""}>
                <Cell>
                  <span className="font-medium">{f.name}</span>
                  <p className="text-xs text-soft">{[f.description, s?.address].filter(Boolean).join(", ")}</p>
                </Cell>
                <Cell>
                  {f.disabled ? <Tag>disabled</Tag> : <State f={s} />}
                  {[s?.refused, s?.fault].filter(Boolean).map((x) => (
                    <p key={x} className="mt-1 max-w-md text-xs text-bad">
                      {x}
                    </p>
                  ))}
                </Cell>
                <Cell className="whitespace-nowrap">{s?.lastContact ? when(s.lastContact) : "—"}</Cell>
                <Cell>{s?.softwareVersion || "—"}</Cell>
                <Cell className="w-0 py-1">
                  <div className="flex justify-end gap-1">
                    <Button disabled={!s?.connected} onClick={() => enter({ kind: "firewall", name: f.name })}>
                      Open
                    </Button>
                    {manage && (
                      <>
                        <Button look="quiet" onClick={() => setInvite(f.name)}>
                          Replace
                        </Button>
                        <Button look="quiet" disabled={isPending} onClick={drop(f.name)}>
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
      </Panel>
      <Panel title="Shared configurations" about={{ doc: "central-management", text: "Parts of the configuration that several firewalls get, such as address objects, policies or DNS settings. They are evaluated in order: if two contain the same setting, the upper one applies." }}>
        <Table head={["Name", "For", "Precedence", ""]} empty="No shared configurations yet.">
          {shared.map((s) => (
            <tr key={s.name} className={s.disabled ? "opacity-55" : ""}>
              <Cell>
                <span className="font-medium">{s.name}</span>
                {s.description && <p className="text-xs text-soft">{s.description}</p>}
                {changes.some((x) => samePath(x.path, ["central", "shared", s.name])) && (
                  <div className="mt-1.5">
                    <Tag tone="warn">edited</Tag>
                  </div>
                )}
              </Cell>
              <Cell>{s.all ? "every firewall" : <Words of={s.firewalls} any="none" />}</Cell>
              <Cell>{s.onConflict === "local" ? "default" : "enforced"}</Cell>
              <Cell className="w-0 py-1">
                <div className="flex justify-end gap-1">
                  <Button onClick={() => enter({ kind: "shared", name: s.name }, "/policies")}>Open</Button>
                  {manage && (
                    <>
                      <Button look="quiet" onClick={() => setEdited(s as Item)}>
                        Settings
                      </Button>
                      <Button look="quiet" disabled={isPending} onClick={() => void change((x) => void (x.shared = x.shared?.filter((o) => o.name !== s.name))).catch(() => {})}>
                        Delete
                      </Button>
                    </>
                  )}
                </div>
              </Cell>
            </tr>
          ))}
        </Table>
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-4">
          <span />
          <div className="flex flex-wrap gap-2">
            {shared.length > 0 && (
              <Button onClick={() => setPreview(true)}>
                <Eye size={16} /> Preview on the firewalls
              </Button>
            )}
            {manage && (
              <Button onClick={() => setEdited({ name: "" })}>
                <Plus size={16} /> Add shared configuration
              </Button>
            )}
          </div>
        </div>
      </Panel>
      {manage && (
        <div className="flex flex-wrap gap-2">
          <Button look="main" onClick={() => setInvite("")}>
            <Plus size={16} /> Add firewall
          </Button>
          <Button onClick={() => setSettings(true)}>Server settings</Button>
        </div>
      )}
      {!operate && <p className="text-soft">Your role only lets you look.</p>}
      {invite !== null && <Invite name={invite} onClose={() => setInvite(null)} />}
      {preview && <Preview onClose={() => setPreview(false)} />}
      {edited && (
        <Editor
          title={edited.name ? `Settings of ${String(edited.name)}` : "Add shared configuration"}
          fields={sharedFields}
          initial={edited}
          config={config}
          keyField="name"
          of="central.shared"
          taken={taken}
          onClose={() => setEdited(null)}
          onSave={(item) =>
            change((x) => {
              const list = (x.shared ??= []);
              const i = list.findIndex((s) => s.name === edited.name);
              const next = item as (typeof list)[number];
              if (i < 0) list.push(next);
              else list[i] = { ...next, config: list[i]?.config };
            })
          }
        />
      )}
      {settings && (
        <Editor
          title="Server settings"
          fields={[addresses, { key: "port", label: "Listen port", help: texts.port, type: "number", placeholder: "8444" }, { key: "off", label: "Disable central management server", type: "check", help: texts.off }]}
          initial={{ addresses: c.addresses, port: c.port }}
          config={config}
          onClose={() => setSettings(false)}
          onSave={({ off, ...rest }) =>
            change((x) => {
              x.addresses = rest.addresses as string[];
              x.port = rest.port as number | undefined;
              if (off) x.role = undefined;
            })
          }
        />
      )}
    </div>
  );
}

export function Central() {
  const draft = useWholeDraft();
  const { manage } = useRights();
  const role = draft.data?.config.central?.role;
  return (
    <>
      <PageHead title="Central management" about={texts.centralManagement} />
      {!draft.data ? (
        <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>
      ) : role === "server" ? (
        <Server />
      ) : role === "client" ? (
        <Client />
      ) : manage ? (
        <div className="space-y-4">
          <StartServer />
          <Join />
        </div>
      ) : (
        <p className="text-soft">Central management is off. An administrator can turn it on.</p>
      )}
    </>
  );
}
