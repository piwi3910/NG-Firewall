import { useQuery } from "@tanstack/react-query";
import { client, take, useDraft, useHardware } from "../api";
import { Feature, turn } from "../feature";
import { Catalogue, toggleFeed, useFeeds } from "../feeds";
import type { Field } from "../form";
import { scope, live as onFirewall } from "../scope";
import { Cell, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { addressObjects, names } from "./collections";
import { Section } from "./system";
import { texts } from "../texts/threats";

const settings: Field[] = [
  {
    key: "zones",
    label: "External zones",
    type: "list",
    only: true,
    options: names("zones"),
    help: texts.zones,
  },
  { key: "lists", label: "Custom blocklists (address objects)", type: "list", only: true, options: addressObjects, help: texts.lists },
  { key: "exceptions", label: "Allowlist", type: "list", only: true, options: addressObjects, help: texts.exceptions },
  {
    key: "earlyDrop",
    label: "Hardware offload (XDP)",
    type: "choice",
    none: "Native driver mode, if supported",
    options: () => [{ value: "off", label: "Disabled, use nftables" }],
    help: texts.earlyDrop,
  },
];

function Hours({ hours }: { hours: { time: string; packetsIn: number; packetsOut: number }[] }) {
  const top = Math.max(1, ...hours.map((h) => h.packetsIn + h.packetsOut));
  const total = hours.reduce((n, h) => n + h.packetsIn + h.packetsOut, 0);
  return (
    <figure className="p-4">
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
  const { can } = useHardware();
  const feeds = useFeeds();
  const live = useQuery({ queryKey: ["threats"], queryFn: () => take(client.GET("/status/threats")), refetchInterval: 10000, enabled: onFirewall });
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const t = config.threatBlocking;
  const s = scope.kind === "shared" ? undefined : live.data;
  return (
    <>
      <PageHead title="Threat blocking" about={texts.threatBlocking} />
      <div className="mb-4 space-y-2 empty:hidden">
        {live.error && scope.kind !== "shared" && <Notice tone="bad">{live.error.message}</Notice>}
      </div>
      <Feature
        title="IP reputation blocking"
        part="threatBlocking"
        value={t?.enabled ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: texts.off },
          { value: "on", label: "On", about: t?.lists?.length ? "Drops traffic from and to the addresses on the lists you chose." : "Starts with the recommended lists, which you can change below." },
        ]}
        onChange={(c, v) => {
          if (v === "on" && !c.threatBlocking?.lists?.length) for (const f of feeds.data ?? []) if (f.advised && f.kind === "addresses") toggleFeed(c, f, true);
          turn(c, "threatBlocking", v === "on");
        }}
      >
      </Feature>
      {s?.active && (
        <div className="mb-4 space-y-4">
          <Panel title="Packets dropped, last 24 hours">
            <Hours hours={s.hours} />
            {s.ports.length > 0 && (
              <ul className="space-y-1 border-t border-line px-4 py-4 text-sm text-soft">
                {s.ports.map((p) => (
                  <li key={p.name}>
                    <Tag mono>{p.name}</Tag> {p.early ? "The network card drops senders on a list." : `The firewall rules drop senders on a list. ${p.reason ?? ""}`}
                  </li>
                ))}
              </ul>
            )}
          </Panel>
          <Panel title="Active feeds">
            <Table sorts head={["Feed", "Entries", "Packets in 7 days", "Updated"]} empty="">
              {s.lists.map((l) => (
                <tr key={l.name}>
                  <Cell className="font-medium">{l.name}</Cell>
                  <Cell sort={l.entries} className="tabular-nums">{l.entries.toLocaleString()}</Cell>
                  <Cell sort={l.packetsIn + l.packetsOut} className="tabular-nums">
                    {l.packetsIn.toLocaleString()} inbound
                    <p className="text-xs text-soft">{l.packetsOut.toLocaleString()} outbound</p>
                  </Cell>
                  <Cell sort={l.updated}>
                    {l.updated ? when(l.updated) : "—"}
                    {l.error && <p className="max-w-xs text-xs text-bad">{l.error}</p>}
                  </Cell>
                </tr>
              ))}
            </Table>
          </Panel>
          <Panel title="Potentially compromised devices" className="xl:col-span-2">
            <Table sorts head={["Device", "Destination", "Feed", "Attempts", "Last seen"]} empty="No internal device contacted a listed address in the last seven days.">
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
      <Catalogue title="Predefined feeds" kind="addresses" />
      <div className="mt-4">
        <Section part={{ key: "threatBlocking", title: "Settings", fields: settings.filter((f) => f.key !== "earlyDrop" || can("early-drop") || t?.earlyDrop) }} config={config} />
      </div>
    </>
  );
}
