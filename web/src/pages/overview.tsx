import { useEffect, useRef, useState } from "react";
import { Link } from "react-router";
import { client, take, useAction, useDraft, useInterfaces, useStatus } from "../api";
import { Button, Cell, Choice, Dialog, Notice, PageHead, Panel, Table, Tag, bits, bytes, duration, when } from "../ui";

function Meter({ label, value, of, text }: { label: string; value: number; of: number; text: string }) {
  const share = of > 0 ? Math.min(1, value / of) : 0;
  return (
    <div className="px-5 py-5">
      <p className="text-xs text-soft">{label}</p>
      <p className="mt-3 text-xl font-medium tracking-[-0.03em] tabular-nums">{text}</p>
      <div role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(share * 100)} className="mt-3 h-[5px] overflow-hidden rounded-full bg-[var(--az-track)]">
        <div className={`h-full rounded-full ${share > 0.9 ? "bg-[var(--az-bad)]" : share > 0.75 ? "bg-[var(--az-warn)]" : "bg-[var(--az-pillar)]"}`} style={{ width: `${share * 100}%` }} />
      </div>
    </div>
  );
}

/** Bytes per second for each interface, from two readings. */
function useRates() {
  const { data, dataUpdatedAt } = useInterfaces();
  const last = useRef<{ at: number; seen: Map<string, [number, number]> }>(undefined);
  const [rates, setRates] = useState(new Map<string, [number, number]>());
  useEffect(() => {
    if (!data) return;
    const seen = new Map(data.map((i): [string, [number, number]] => [i.name, [i.rxBytes, i.txBytes]]));
    const before = last.current;
    if (before && dataUpdatedAt > before.at) {
      const s = (dataUpdatedAt - before.at) / 1000;
      setRates(new Map([...seen].flatMap(([n, [rx, tx]]) => {
        const old = before.seen.get(n);
        return old ? [[n, [Math.max(0, rx - old[0]) / s, Math.max(0, tx - old[1]) / s]]] : [];
      })));
    }
    last.current = { at: dataUpdatedAt, seen };
  }, [data, dataUpdatedAt]);
  return { interfaces: data ?? [], rates };
}

type Link = "up" | "down" | "all";
const none = "\n"; // no zone can have this name
const key = "ngfw-traffic-link";
const stored = (): Link => {
  try {
    const v = localStorage.getItem(key);
    return v === "down" || v === "all" ? v : "up";
  } catch {
    return "up"; // the browser refuses storage
  }
};

function Traffic() {
  const draft = useDraft();
  const { interfaces, rates } = useRates();
  const [link, setLink] = useState(stored);
  const [zone, setZone] = useState("");
  const [search, setSearch] = useState("");
  const zones = draft.data?.config.zones ?? [];
  const zoneOf = (name: string) => zones.find((z) => z.interfaces.includes(name))?.name;
  const choose = (v: Link) => {
    setLink(v);
    try {
      localStorage.setItem(key, v);
    } catch {
      // It lasts until the page is loaded again.
    }
  };
  const words = search.trim().toLowerCase();
  const found = interfaces.filter((i) => (!zone || (zoneOf(i.name) ?? none) === zone) && [i.name, i.mac, ...i.addresses].some((x) => x.toLowerCase().includes(words)));
  const up = found.filter((i) => i.up);
  const down = found.filter((i) => !i.up);
  const shown = link === "all" ? found : link === "up" ? up : down;
  // A port in a zone should have a link, so say when it has none.
  const missing = down.filter((i) => zoneOf(i.name));
  return (
    <Panel title="Traffic">
      <div className="flex flex-wrap items-center gap-3 border-b border-line px-5 py-3">
        <Choice
          label="Show interfaces"
          value={link}
          onChange={choose}
          options={[
            { value: "up", label: "Connected", count: up.length },
            { value: "down", label: "Not connected", count: down.length },
            { value: "all", label: "All", count: found.length },
          ]}
        />
        <select aria-label="Zone" className="field w-auto max-md:w-full" value={zone} onChange={(e) => setZone(e.target.value)}>
          <option value="">All zones</option>
          {zones.map((z) => (
            <option key={z.name} value={z.name}>
              {z.name}
            </option>
          ))}
          <option value={none}>In no zone</option>
        </select>
        <input aria-label="Search interfaces" type="search" className="field min-w-48 flex-1" placeholder="Name or address" value={search} onChange={(e) => setSearch(e.target.value)} />
      </div>
      <Table head={["Interface", "Zone", "Link", "Addresses", "Receiving", "Sending", "Received", "Sent"]} empty={zone || words ? "Nothing matches." : link === "up" ? "No interface is connected." : link === "down" ? "All interfaces are connected." : "No interfaces."}>
        {shown.map((i) => (
          <tr key={i.name}>
            <Cell>
              <span className="font-mono font-medium">{i.name}</span>
            </Cell>
            <Cell>{zoneOf(i.name)}</Cell>
            <Cell>
              <Tag tone={i.up ? "good" : "plain"}>{i.up ? (i.speedMbps ? `${i.speedMbps} Mbit/s` : "up") : "down"}</Tag>
            </Cell>
            <Cell className="font-mono text-xs">{i.addresses.filter((a) => !a.startsWith("fe80")).map((a) => <div key={a}>{a}</div>)}</Cell>
            <Cell className="whitespace-nowrap tabular-nums">{bits(rates.get(i.name)?.[0])}</Cell>
            <Cell className="whitespace-nowrap tabular-nums">{bits(rates.get(i.name)?.[1])}</Cell>
            <Cell className="whitespace-nowrap tabular-nums">{bytes(i.rxBytes)}</Cell>
            <Cell className="whitespace-nowrap tabular-nums">{bytes(i.txBytes)}</Cell>
          </tr>
        ))}
      </Table>
      {link === "up" && missing.length > 0 && (
        <p className="border-t border-line px-5 py-3 text-sm text-soft">Not connected, but in a zone: {missing.map((i) => `${i.name} (${zoneOf(i.name)})`).join(", ")}</p>
      )}
    </Panel>
  );
}

export function Overview() {
  const status = useStatus();
  const interfaces = useInterfaces().data ?? [];
  const [asking, setAsking] = useState(false);
  const clear = useAction(() => take(client.DELETE("/status/connections")));
  const s = status.data;
  if (!s) return <p className="text-soft">{status.error?.message ?? "Loading…"}</p>;
  return (
    <>
      <PageHead title={s.hostname} about={`NG Firewall ${s.softwareVersion} on ${s.architecture}, running for ${duration(s.uptimeSeconds)}`} />
      <div className="space-y-5">
        {status.error && <Notice tone="bad">{status.error.message}</Notice>}
        {s.fault && <Notice tone="bad">The running configuration is not fully in force: {s.fault}</Notice>}
        {s.notice && <Notice tone="warn">{s.notice}</Notice>}
        {interfaces.filter((i) => i.problem).map((i) => (
          <Notice key={i.name} tone="warn">{i.name}: {i.problem}</Notice>
        ))}
        <Panel className="grid divide-line max-lg:divide-y lg:grid-cols-4 lg:divide-x">
          <Meter label="Processor load" value={s.load} of={s.cpuCount} text={`${s.load.toFixed(2)} of ${s.cpuCount}`} />
          <Meter label="Memory" value={s.memoryUsed} of={s.memoryTotal} text={`${bytes(s.memoryUsed)} of ${bytes(s.memoryTotal)}`} />
          <Meter label="Connections" value={s.connections} of={s.connectionsMax} text={s.connections.toLocaleString()} />
          <div className="px-5 py-5">
            <p className="text-xs text-soft">Configuration</p>
            <p className="mt-3 text-xl font-medium tracking-[-0.03em]">
              <Link to="/history" className="hover:underline">
                Version {s.version.version}
              </Link>
            </p>
            <p className="mt-1 text-xs text-soft">
              {s.version.user}, {when(s.version.time)}
            </p>
          </div>
        </Panel>
        <Traffic />
        <Panel title="Connections" className="pb-5">
          <p className="max-w-2xl px-5 pt-4 pb-4 text-sm text-soft">A commit decides about new connections. Those already allowed go on until they close. End them all to make them pass the policies again.</p>
          <Button look="danger" className="ml-5" onClick={() => setAsking(true)}>
            End all connections
          </Button>
        </Panel>
      </div>
      {asking && (
        <Dialog title="End all connections?" onClose={() => setAsking(false)}>
          <p>Calls, downloads and games in progress stop. Most programs connect again by themselves.</p>
          {clear.error && <Notice tone="bad">{clear.error.message}</Notice>}
          <div className="mt-5 flex justify-end gap-2">
            <Button onClick={() => setAsking(false)}>Cancel</Button>
            <Button look="main" disabled={clear.isPending} onClick={() => clear.mutate(undefined, { onSuccess: () => setAsking(false) })}>
              End connections
            </Button>
          </div>
        </Dialog>
      )}
    </>
  );
}
