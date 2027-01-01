import { useQuery } from "@tanstack/react-query";
import { client, type Config, take, useDraft, useEdit, useHardware, useRights } from "../api";
import { Feature, turn } from "../feature";
import type { Field } from "../form";
import { scope, live as onFirewall } from "../scope";
import { Cell, Check, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { names } from "./collections";
import { Section } from "./system";

const useFeeds = () => useQuery({ queryKey: ["threat-feeds"], queryFn: () => take(client.GET("/threat-feeds")), staleTime: Number.POSITIVE_INFINITY });

const settings: Field[] = [
  {
    key: "zones",
    label: "Zones where the internet comes in",
    type: "list",
    only: true,
    options: names("zones"),
    help: "Senders on a list are dropped there. Nobody in the other zones reaches an address on a list",
  },
  { key: "lists", label: "Address objects to block", type: "list", only: true, options: names("addresses"), help: "The lists above, and others you made, such as a feed of your own" },
  { key: "exceptions", label: "Never block", type: "list", only: true, options: names("addresses"), help: "Address objects to leave alone here. Policies still decide about them" },
  {
    key: "earlyDrop",
    label: "Let the network card do it",
    type: "choice",
    none: "Where its driver can",
    options: () => [{ value: "off", label: "Never, only the firewall rules" }],
    help: "Saves the processor work during an attack. Turn it off if the card misbehaves",
  },
];

/** Turns a ready-made list on or off, with the address object it needs. */
function toggle(c: Config, feed: string, on: boolean) {
  c.threatBlocking ??= {};
  const t = c.threatBlocking;
  const objects = c.addresses.filter((a) => a.type === "feed" && a.catalog === feed).map((a) => a.name);
  if (!on) {
    t.lists = (t.lists ?? []).filter((l) => !objects.includes(l));
    if (t.lists.length === 0) t.enabled = false;
    return;
  }
  let name = objects[0];
  if (!name) {
    name = feed;
    for (let n = 2; c.addresses.some((a) => a.name === name); n++) name = `${feed}-${n}`;
    c.addresses.push({ name, type: "feed", catalog: feed as NonNullable<Config["addresses"][number]["catalog"]> });
  }
  t.lists = [...(t.lists ?? []), name];
  t.enabled = true;
  // Where the firewall hides inside addresses is where the internet is.
  if (!t.zones?.length) t.zones = [...new Set((c.standards ?? []).filter((s) => !s.disabled && s.sender).map((s) => s.to))];
}

function Hours({ hours }: { hours: { time: string; packetsIn: number; packetsOut: number }[] }) {
  const top = Math.max(1, ...hours.map((h) => h.packetsIn + h.packetsOut));
  const total = hours.reduce((n, h) => n + h.packetsIn + h.packetsOut, 0);
  return (
    <figure className="p-5">
      <div className="flex h-28 items-end gap-1" role="img" aria-label={`${total.toLocaleString()} packets stopped in the last 24 hours`}>
        {hours.map((h) => {
          const n = h.packetsIn + h.packetsOut;
          return (
            <div key={h.time} className="flex h-full flex-1 items-end bg-hover" title={`${when(h.time)}: ${h.packetsIn.toLocaleString()} packets from listed addresses, ${h.packetsOut.toLocaleString()} to them`}>
              <div className="w-full bg-accent" style={{ height: n ? `${Math.max(3, (100 * n) / top)}%` : 0 }} />
            </div>
          );
        })}
      </div>
      <figcaption className="mt-3 flex justify-between text-xs text-soft">
        <span>24 hours ago</span>
        <span className="tabular-nums">{total.toLocaleString()} packets, at most {(total ? top : 0).toLocaleString()} in an hour</span>
        <span>now</span>
      </figcaption>
    </figure>
  );
}

export function Threats() {
  const draft = useDraft();
  const edit = useEdit();
  const { can } = useHardware();
  const { operate } = useRights();
  const feeds = useFeeds();
  const live = useQuery({ queryKey: ["threats"], queryFn: () => take(client.GET("/status/threats")), refetchInterval: 10000, enabled: onFirewall });
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const t = config.threatBlocking;
  const used = (feed: string) => config.addresses.some((a) => a.type === "feed" && a.catalog === feed && t?.lists?.includes(a.name));
  const s = scope.kind === "shared" ? undefined : live.data;
  return (
    <>
      <PageHead title="Threat blocking" about="Threat feeds, also called IP reputation: drops traffic from and to addresses on public lists of attackers and criminals, before any policy looks at it." />
      <div className="mb-4 space-y-2 empty:hidden">
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        {live.error && scope.kind !== "shared" && <Notice tone="bad">{live.error.message}</Notice>}
      </div>
      <Feature
        title="Block dangerous addresses"
        part="threatBlocking"
        value={t?.enabled ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: "Only policies decide." },
          { value: "on", label: "On", about: t?.lists?.length ? "Drops traffic from and to the addresses on the lists you chose." : "Drops traffic from and to the addresses on the recommended lists. You can change them below." },
        ]}
        onChange={(c, v) => {
          if (v === "on" && !c.threatBlocking?.lists?.length) for (const f of feeds.data ?? []) if (f.advised) toggle(c, f.name, true);
          turn(c, "threatBlocking", v === "on");
        }}
      >
        <p className="text-sm text-soft">Needs no module and hardly any memory. The firewall downloads the lists after the commit and keeps them up to date.</p>
      </Feature>
      {s?.active && (
        <div className="mb-6 grid items-start gap-5 xl:grid-cols-2">
          <Panel title="Stopped in the last 24 hours">
            <Hours hours={s.hours} />
            {s.ports.length > 0 && (
              <ul className="space-y-1 border-t border-line px-5 py-4 text-sm text-soft">
                {s.ports.map((p) => (
                  <li key={p.name}>
                    <Tag mono>{p.name}</Tag> {p.early ? "The network card drops senders on a list." : `The firewall rules drop senders on a list. ${p.reason ?? ""}`}
                  </li>
                ))}
              </ul>
            )}
          </Panel>
          <Panel title="Lists in use">
            <Table sorts head={["List", "Entries", "Packets in 7 days", "Updated"]} empty="">
              {s.lists.map((l) => (
                <tr key={l.name}>
                  <Cell className="font-medium">{l.name}</Cell>
                  <Cell sort={l.entries} className="tabular-nums">{l.entries.toLocaleString()}</Cell>
                  <Cell sort={l.packetsIn + l.packetsOut} className="tabular-nums">
                    {l.packetsIn.toLocaleString()} in
                    <p className="text-xs text-soft">{l.packetsOut.toLocaleString()} out</p>
                  </Cell>
                  <Cell sort={l.updated}>
                    {l.updated ? when(l.updated) : "—"}
                    {l.error && <p className="max-w-xs text-xs text-bad">{l.error}</p>}
                  </Cell>
                </tr>
              ))}
            </Table>
          </Panel>
          <Panel title="Devices to check" className="xl:col-span-2">
            <Table sorts head={["Device", "Tried to reach", "List", "Attempts", "Last"]} empty="No device inside tried to reach an address on a list in the last seven days.">
              {s.devices.map((d) => (
                <tr key={d.address}>
                  <Cell className="font-mono text-xs">{d.address}</Cell>
                  <Cell className="font-mono text-xs">{d.destination}</Cell>
                  <Cell>{d.list}</Cell>
                  <Cell sort={d.attempts} className="tabular-nums">{d.attempts.toLocaleString()}</Cell>
                  <Cell sort={d.last}>{when(d.last)}</Cell>
                </tr>
              ))}
            </Table>
          </Panel>
        </div>
      )}
      <Panel title="Ready-made lists">
        <Table head={["Block", "List", "Terms"]} empty={feeds.error?.message ?? "Loading…"}>
          {(feeds.data ?? []).map((f) => (
            <tr key={f.name}>
              <Cell>
                <Check aria-label={`Block ${f.title}`} checked={used(f.name)} disabled={!operate || edit.isPending} onChange={() => edit.mutate((c) => toggle(c, f.name, !used(f.name)))} />
              </Cell>
              <Cell>
                <span className="flex flex-wrap items-center gap-2 font-medium">
                  {f.title} {f.advised && <Tag tone="good">recommended</Tag>}
                </span>
                <p className="mt-1 max-w-lg text-sm text-soft">{f.description}</p>
              </Cell>
              <Cell className="text-xs text-soft">
                <p className="max-w-xs">{f.credit}</p>
                <a href={f.terms} target="_blank" rel="noreferrer" className="text-link">
                  Terms of use
                </a>
              </Cell>
            </tr>
          ))}
        </Table>
      </Panel>
      <div className="mt-6">
        <Section part={{ key: "threatBlocking", title: "Settings", fields: settings.filter((f) => f.key !== "earlyDrop" || can("early-drop") || t?.earlyDrop) }} config={config} />
      </div>
    </>
  );
}
