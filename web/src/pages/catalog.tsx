import { useQuery } from "@tanstack/react-query";
import { ArrowUp, Box, Download, ExternalLink, Monitor, RefreshCw, Trash2 } from "lucide-react";
import { type ReactNode, useState } from "react";
import { Link } from "react-router";
import { client, take, useAction, useDraft, useRights } from "../api";
import { Along } from "../collection";
import { type Field, Input, type Item } from "../form";
import { making } from "../making";
import type { Net } from "../networks";
import { certificates, holdsMachines, outsideZones } from "../objects";
import type { components } from "../schema";
import { bytes, Button, Cell, Check, Choice, Dialog, IconButton, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { names } from "./collections";
import { State } from "../feature";

type App = components["schemas"]["ContainerApp"];
type Installed = components["schemas"]["InstalledApp"];

const Away = ({ to, children }: { to: string; children: ReactNode }) => (
  <a href={to} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 break-all text-link">
    {children} <ExternalLink size={13} aria-hidden className="shrink-0" />
  </a>
);

type Interface = NonNullable<ReturnType<typeof useDraft>["data"]>["config"]["interfaces"][number];

/** Where an app can be when it gets no address in the network of an interface. No interface has such a name. */
const inside = "/inside";
const ethernet = ["ethernet", "vlan", "bridge", "bond", "wifi"];
/** A machine joins every network, a container that of a bridge. On other interfaces the firewall forwards to it. */
const joins = (i: Interface | undefined, machine: boolean) => !!i && (machine ? holdsMachines(i) : i.type === "bridge" && i.mode === "static");

const memory = (mb: number) => (mb < 1024 ? `${mb} MB` : `${(mb / 1024).toFixed(1)} GB`);

/** Says how an app runs, the same way everywhere. */
const Kind = ({ machine }: { machine: boolean }) => {
  const Icon = machine ? Monitor : Box;
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap text-ink-2">
      <Icon size={14} aria-hidden /> {machine ? "Virtual machine" : "Container"}
    </span>
  );
};

/** The logo of an app, which leads to its makers as some of them ask, or a neutral picture where it has none. */
const Logo = ({ app }: { app: App }) => {
  const Icon = app.machine ? Monitor : Box;
  const box = "flex size-10 shrink-0 items-center justify-center overflow-hidden rounded-lg border border-line bg-raised text-soft";
  if (!app.logo)
    return (
      <span className={box}>
        <Icon size={20} aria-hidden />
      </span>
    );
  // The link Website says the same in words, so keyboards and screen readers need only that one.
  return (
    <a href={app.website} target="_blank" rel="noreferrer" tabIndex={-1} aria-hidden className={box}>
      <img src={app.logo} alt="" className="size-8 object-contain" />
    </a>
  );
};

/** A machine takes all its memory, a container only what it needs. */
const about = (a: App) => (a.machine ? `${a.version === "newest" ? "Newest version" : `Version ${a.version}`}, with ${memory(a.memoryMb)} of memory.` : `Version ${a.version}, up to ${memory(a.memoryMb)} of memory.`);

function Install({ app, onClose }: { app: App; onClose: () => void }) {
  const draft = useDraft();
  const [item, setItem] = useState<Item>({ from: [] });
  // A machine is a device like others, so the first offer is a network inside.
  const usual = () => {
    const c = draft.data?.config;
    const out = c && outsideZones(c);
    return c?.interfaces.find((i) => i.name !== "apps" && i.mode === "static" && holdsMachines(i) && c.zones.some((z) => z.interfaces.includes(i.name) && !out!.has(z.name)))?.name ?? inside;
  };
  const place = (item.place as string) || (app.machine ? usual() : undefined);
  const network = place === inside ? undefined : place;
  const [accepted, setAccepted] = useState(false);
  const [done, setDone] = useState<Installed | null>(null);
  const install = useAction(() =>
    take(
      client.POST("/container-apps/{app}/install", {
        params: { path: { app: app.name } },
        body: {
          name: (item.name as string) || undefined,
          version: (item.version as string) || undefined,
          firewallAddress: !place || undefined,
          interface: network,
          address: (place && (item.address as string)) || undefined,
          from: item.from as string[],
          settings: app.settings.filter((s) => item[`setting ${s.name}`]).map((s) => ({ name: s.name, value: String(item[`setting ${s.name}`]) })),
          publish: item.hostName ? { hostName: String(item.hostName), certificate: (item.certificate as string) || undefined, from: (item.publishTo as string[] | undefined) ?? [] } : undefined,
          acceptTerms: accepted,
        },
      }),
    ),
  );
  if (!draft.data) return null;
  const { config } = draft.data;
  const chosen = config.interfaces.find((i) => i.name === network);
  const zoneOf = (name: string) => config.zones.find((z) => z.interfaces.includes(name))?.name;
  const [newest, ...others] = app.versions;
  const fields: Field[] = [
    ...(others.length > 0
      ? [{ key: "version", label: "Version", type: "choice", none: `${newest?.version}, the newest`, options: () => others.map((v) => ({ value: v.version, label: v.version })), help: "Take an earlier one only if you have a reason" } satisfies Field]
      : []),
    ...app.settings.map((s): Field => ({ key: `setting ${s.name}`, label: s.title, type: s.secret ? "password" : "text", placeholder: s.placeholder, help: s.help })),
    { key: "from", label: "Who may open it", type: "list", only: true, options: names("zones"), help: joins(chosen, app.machine) ? "Zones whose devices reach the app. A policy is added for each. Devices in the network of the app always do" : "Zones whose devices reach the app. A policy is added for each" },
    {
      key: "place",
      label: app.machine ? "Network" : "Where devices find it",
      type: "choice",
      none: app.machine ? undefined : "At the address of the firewall",
      options: making(
        (c) => [
          ...c.interfaces
            .filter((i) => i.name !== "apps" && (app.machine ? holdsMachines(i) : ethernet.includes(i.type) && i.mode !== "none" && (zoneOf(i.name) || joins(i, false)) && !c.vrfs?.some((v) => v.interfaces.includes(i.name))))
            .map((i) => ({ value: i.name, label: app.machine ? undefined : `At an address of its own on ${i.name}`, port: i.name, zone: zoneOf(i.name) })),
          { value: inside, label: app.machine ? "The network for apps, apart from your devices" : "Only in the network for apps" },
        ],
        { kind: "interfaces", with: { type: "bridge", mode: "static" } },
      ),
      help: !place
        ? "The app runs in a network of its own, and the firewall forwards its ports"
        : place === inside
          ? "Devices need a route to that network, which they have when this firewall is their router"
          : joins(chosen, app.machine)
            ? app.machine
              ? "The machine joins this network as a device of its own, with the whole address. Nothing is forwarded or translated"
              : "The app joins this bridge, so devices there also find it by themselves"
            : "The app runs in a network of its own. The firewall answers for it at this address and forwards its ports",
    },
    ...(place
      ? [
          {
            key: "address",
            label: "Address",
            net: { from: (n: Net) => n.interface === place, free: true, only: "ipv4" as const },
            placeholder: chosen?.mode === "dhcp" ? "192.168.1.50" : "A free one",
            help: chosen?.mode === "dhcp" ? "A free address in that network. Choose one that the router there does not hand out, or reserve it there" : undefined,
          },
        ]
      : []),
    { key: "name", label: "Name", placeholder: app.name, help: "Small letters, digits and dashes" },
    ...(app.hasWeb ? [{ key: "hostName", label: "Publish under a name", placeholder: `${app.name}.example.com`, help: "Optional. The reverse proxy of this firewall then offers its web page under this name, also to the internet if you choose that zone" } satisfies Field] : []),
    ...(item.hostName
      ? [
          { key: "certificate", label: "Certificate", type: "choice", none: "None, without encryption", options: certificates } satisfies Field,
          { key: "publishTo", label: "Who may open that name", type: "list", only: true, options: names("zones"), help: "Only the web page, and nothing else of the app" } satisfies Field,
        ]
      : []),
  ];
  if (done) {
    return (
      <Dialog title={`${app.title} is in the draft`} onClose={onClose}>
        <div className="space-y-4 text-sm">
          <p>Commit the draft to download and start it. The first start can take some minutes.{app.machine && " It is at Virtual machines too, with its screen."}</p>
          {done.web && (
            <p>
              Then open it at <Away to={done.web}>{done.web}</Away>
            </p>
          )}
          {done.notes.map((n) => (
            <p key={n} className="text-soft">
              {n}
            </p>
          ))}
          <div className="flex justify-end border-t border-line pt-5">
            <Button look="main" onClick={onClose}>
              Close
            </Button>
          </div>
        </div>
      </Dialog>
    );
  }
  return (
    <Dialog wide={app.machine} title={`Install ${app.title}`} onClose={onClose}>
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          install.mutate(undefined, { onSuccess: setDone });
        }}
      >
        {install.error && <Notice tone="bad">{install.error.message}</Notice>}
        {app.warning && <Notice tone="warn">{app.warning}</Notice>}
        <p className="text-sm text-soft">
          <span className="mb-1 block">
            <Kind machine={app.machine} />
          </span>
          {about(app)} License: {app.license}. {app.source}
        </p>
        <div className={app.machine ? "grid items-start gap-5 sm:grid-cols-2 lg:grid-cols-3" : "space-y-5"}>
          {fields.map((f) => (
            <Input key={f.key} field={f} item={{ ...item, place }} config={config} onChange={(v) => setItem((i) => ({ ...i, ...(f.key === "place" && { address: undefined }), [f.key]: v }))} />
          ))}
        </div>
        {app.terms.length > 0 && (
          <div className="space-y-3 border-t border-line pt-5 text-sm">
            <p>This app is not open source. Its makers ask you to agree to:</p>
            <ul className={`list-disc pl-5 ${app.machine ? "flex flex-wrap gap-x-10 gap-y-1" : "space-y-1"}`}>
              {app.terms.map((t) => (
                <li key={t.url}>
                  <Away to={t.url}>{t.title}</Away>
                </li>
              ))}
            </ul>
            <Check checked={accepted} onChange={(e) => setAccepted(e.target.checked)}>
              I read these terms and accept them
            </Check>
          </div>
        )}
        <div className="flex justify-end gap-2 border-t border-line pt-5">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit" disabled={install.isPending || (app.terms.length > 0 && !accepted)}>
            Add to draft
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function Confirm({ title, action, busy, error, onConfirm, onClose, children }: { title: string; action: string; busy: boolean; error?: Error | null; onConfirm: () => void; onClose: () => void; children: ReactNode }) {
  return (
    <Dialog title={title} onClose={onClose}>
      <div className="space-y-5 text-sm">
        {error && <Notice tone="bad">{error.message}</Notice>}
        <div>{children}</div>
        <div className="flex justify-end gap-2 border-t border-line pt-5">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="danger" disabled={busy} onClick={onConfirm}>
            {action}
          </Button>
        </div>
      </div>
    </Dialog>
  );
}

export function Catalog() {
  const { operate } = useRights();
  const draft = useDraft();
  const catalog = useQuery({ queryKey: ["container-apps"], queryFn: () => take(client.GET("/container-apps")), staleTime: 60000 });
  const status = useQuery({ queryKey: ["app-catalog"], queryFn: () => take(client.GET("/status/app-catalog")), refetchInterval: 60000 });
  const refresh = useAction(() => take(client.POST("/container-apps/refresh")));
  const live = useQuery({ queryKey: ["containers"], queryFn: () => take(client.GET("/status/containers")), refetchInterval: 5000 });
  const machines = draft.data?.config.virtualMachines?.filter((m) => m.app) ?? [];
  const running = useQuery({ queryKey: ["virtual-machines"], queryFn: () => take(client.GET("/status/virtual-machines")), refetchInterval: 5000, enabled: machines.length > 0 });
  const data = useQuery({ queryKey: ["container-data"], queryFn: () => take(client.GET("/status/container-data")), refetchInterval: 30000 });
  const update = useAction((name: string) => take(client.POST("/installed-apps/{name}/update", { params: { path: { name } } })));
  const remove = useAction((name: string) => take(client.DELETE("/installed-apps/{name}", { params: { path: { name } } })));
  const erase = useAction((name: string) => take(client.DELETE("/status/container-data/{name}", { params: { path: { name } } })));
  const [chosen, setChosen] = useState<App | null>(null);
  const [asked, setAsked] = useState<{ kind: "remove" | "erase"; name: string } | null>(null);

  const [kind, setKind] = useState<"all" | "machine" | "container">("all");

  const apps = catalog.data ?? [];
  const systems = apps.filter((a) => a.machine);
  const shown = kind === "all" ? apps : apps.filter((a) => a.machine === (kind === "machine"));
  const containers = draft.data?.config.containers ?? [];
  const installed = containers.filter((c) => c.app && !c.app.includes("/"));
  const parts = (name: string) => containers.filter((c) => c.name === name || (c.app?.includes("/") && c.name === `${name}-${c.app.split("/")[1]}`));
  const title = (app?: string) => apps.find((a) => a.name === app)?.title ?? app;
  const left = (data.data ?? []).filter((d) => !d.inUse);
  const failed = draft.error ?? catalog.error ?? live.error ?? running.error ?? update.error;
  return (
    <>
      <PageHead title="App catalogue" about="Ready-made apps and systems that run in containers and virtual machines on this firewall, apart from the firewall itself. Each one is downloaded from the internet when you commit." />
      <div className="space-y-8">
        {failed && <Notice tone="bad">{failed.message}</Notice>}
        <Panel title="Your apps">
          <Table head={["App", "Type", "State", "Version", "Memory", ""]} empty="Nothing is installed yet. Choose an app below.">
            {[
              ...installed.map((c) => {
              const s = live.data?.find((x) => x.name === c.name);
              const others = parts(c.name).map((p) => live.data?.find((x) => x.name === p.name));
              // The app works when all its parts do.
              const worst = others.find((x) => x?.state === "fault") ?? others.find((x) => x?.state === "starting") ?? s;
              const used = others.reduce((n, x) => n + (x?.memoryBytes ?? 0), 0);
              // An update that is in the draft already is not offered again.
              const newer = s?.image === c.image ? s?.newer : undefined;
              return (
                <tr key={c.name}>
                  <Cell className="min-w-56">
                    <span className="font-medium">{title(c.app)}</span>
                    <p className="text-xs text-soft">
                      {c.name}
                      {s?.web && (
                        <>
                          {", "}
                          <Away to={s.web}>{s.web}</Away>
                        </>
                      )}
                    </p>
                  </Cell>
                  <Cell>
                    <Kind machine={false} />
                  </Cell>
                  <Cell>{worst ? <State state={worst.state} message={worst.message} /> : <span className="text-soft">not committed</span>}</Cell>
                  <Cell>
                    <span className="font-mono text-xs">{c.image.split("@")[0]?.split(":").pop()}</span>
                    {newer && (
                      <div className="mt-1.5">
                        <Tag tone="warn">{newer} is available</Tag>
                      </div>
                    )}
                  </Cell>
                  <Cell className="tabular-nums">{used ? bytes(used) : "—"}</Cell>
                  <Cell className="w-0 py-1">
                    {operate && (
                      <div className="flex justify-end">
                        {newer && (
                          <IconButton label={`Update ${c.name}`} disabled={update.isPending} onClick={() => update.mutate(c.name)}>
                            <ArrowUp size={16} />
                          </IconButton>
                        )}
                        <IconButton
                          label={`Remove ${c.name}`}
                          onClick={() => {
                            remove.reset();
                            setAsked({ kind: "remove", name: c.name });
                          }}
                        >
                          <Trash2 size={16} />
                        </IconButton>
                      </div>
                    )}
                  </Cell>
                </tr>
              );
              }),
              ...machines.map((m) => {
                const s = running.data?.find((x) => x.name === m.name);
                return (
                  <tr key={m.name}>
                    <Cell className="min-w-56">
                      <span className="font-medium">{title(m.app)}</span>
                      <p className="text-xs text-soft">
                        {m.name}
                        {s?.web && (
                          <>
                            {", "}
                            <Away to={s.web}>{s.web}</Away>
                          </>
                        )}
                      </p>
                    </Cell>
                    <Cell>
                      <Link to={`/virtual-machines?open=virtualMachines:${encodeURIComponent(m.name)}`} className="text-link">
                        <Kind machine />
                      </Link>
                    </Cell>
                    <Cell>{s ? <State state={s.state} message={s.message} /> : <span className="text-soft">not committed</span>}</Cell>
                    <Cell>—</Cell>
                    <Cell className="tabular-nums">{s?.memoryBytes ? bytes(s.memoryBytes) : "—"}</Cell>
                    <Cell className="w-0 py-1">
                      {operate && (
                        <div className="flex justify-end">
                          <IconButton
                            label={`Remove ${m.name}`}
                            onClick={() => {
                              remove.reset();
                              setAsked({ kind: "remove", name: m.name });
                            }}
                          >
                            <Trash2 size={16} />
                          </IconButton>
                        </div>
                      )}
                    </Cell>
                  </tr>
                );
              }),
            ]}
          </Table>
        </Panel>
        <section>
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-lg font-semibold">Available apps</h2>
            <Choice
              label="Show apps"
              value={kind}
              onChange={setKind}
              options={[
                { value: "all", label: "All", count: apps.length },
                { value: "container", label: "Containers", count: apps.length - systems.length },
                { value: "machine", label: "Virtual machines", count: systems.length },
              ]}
            />
          </div>
          {status.data && (
            <div className="mb-4 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-soft">
              <span>
                Catalogue of {when(status.data.built)}. The firewall fetches a newer one every day.
                {status.data.checked && !status.data.error && ` Last looked ${when(status.data.checked)}.`}
              </span>
              {operate && (
                <Button disabled={refresh.isPending} onClick={() => refresh.mutate()}>
                  <RefreshCw size={16} /> Look now
                </Button>
              )}
              {status.data.error && <p className="w-full text-warn">Looking for a newer one did not work: {status.data.error}</p>}
              {status.data.leftOut.length > 0 && <p className="w-full">These apps need a newer version of the firewall: {status.data.leftOut.join(", ")}</p>}
            </div>
          )}
          {catalog.isPending && <p className="text-soft">Loading…</p>}
          <ul className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
            {shown.map((a) => (
              <li key={a.name} className="contents">
                <Panel className="flex flex-col p-5">
                  <div className="flex items-start gap-3">
                    <Logo app={a} />
                    <div className="min-w-0 flex-1">
                      <h3 className="font-semibold">{a.title}</h3>
                      <p className="mt-0.5">
                        <Kind machine={a.machine} />
                      </p>
                    </div>
                    <Tag>{a.category}</Tag>
                  </div>
                  <p className="mt-2 text-sm text-ink-2">{a.about}</p>
                  <p className="mt-2 mb-4 text-xs text-soft">
                    {about(a)} License: {a.license}.
                  </p>
                  {a.problem && <p className="mb-4 text-xs text-warn">Not on this firewall: {a.problem}</p>}
                  <div className="mt-auto flex flex-wrap items-center justify-between gap-3">
                    <span className="flex flex-wrap gap-x-3 gap-y-1 text-sm">
                      <Away to={a.website}>Website</Away>
                      {a.docs && <Away to={a.docs}>Docs</Away>}
                      {a.code && <Away to={a.code}>Source</Away>}
                      {a.versions[0]?.notes && <Away to={a.versions[0].notes}>What is new</Away>}
                    </span>
                    {operate && (
                      <Button aria-label={`Install ${a.title}`} disabled={!!a.problem || !draft.data} onClick={() => setChosen(a)}>
                        <Download size={16} /> Install
                      </Button>
                    )}
                  </div>
                </Panel>
              </li>
            ))}
          </ul>
          <p className="mt-4 text-xs text-soft">Names and logos belong to their owners, who are not connected to Kuvryn Guard and do not endorse it.</p>
        </section>
        {left.length > 0 && (
          <Panel title="Data left behind">
            <Table head={["Container", "Size", ""]} empty="">
              {left.map((d) => (
                <tr key={d.name}>
                  <Cell>{d.name}</Cell>
                  <Cell className="tabular-nums">{bytes(d.bytes)}</Cell>
                  <Cell className="w-0 py-1">
                    {operate && (
                      <IconButton
                        label={`Delete the data of ${d.name}`}
                        onClick={() => {
                          erase.reset();
                          setAsked({ kind: "erase", name: d.name });
                        }}
                      >
                        <Trash2 size={16} />
                      </IconButton>
                    )}
                  </Cell>
                </tr>
              ))}
            </Table>
          </Panel>
        )}
      </div>
      {chosen && <Install app={chosen} onClose={() => setChosen(null)} />}
      {asked?.kind === "remove" && (
        <Confirm title={`Remove ${asked.name}`} action="Remove from draft" busy={remove.isPending} error={remove.error} onClose={() => setAsked(null)} onConfirm={() => remove.mutate(asked.name, { onSuccess: () => setAsked(null) })}>
          <Along name={asked.name} />
        </Confirm>
      )}
      {asked?.kind === "erase" && (
        <Confirm title={`Delete the data of ${asked.name}`} action="Delete for good" busy={erase.isPending} error={erase.error} onClose={() => setAsked(null)} onConfirm={() => erase.mutate(asked.name, { onSuccess: () => setAsked(null) })}>
          This cannot be undone, also not by going back to an earlier version of the configuration.
        </Confirm>
      )}
    </>
  );
}
