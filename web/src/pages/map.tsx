import { useQuery } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, Globe, type LucideIcon, Network, Plus, Shield, X } from "lucide-react";
import { type ReactNode, useEffect, useLayoutEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router";
import type { components } from "../schema";
import { client, take, useInterfaces, useRights, useStatus } from "../api";
import { colors, Legend, Ranking, Spark } from "../charts";
import { logPage, word } from "../search";
import { Button, IconButton, Notice, PageHead, Panel, rate, Tag } from "../ui";
import { AddToObject, Correct, type Device, keyOf, KindIcon, placeOf, titleOf, useFound, whatOf } from "./found";

type Port = components["schemas"]["MapInterface"];
type Flow = components["schemas"]["DeviceFlow"];
type Speed = { receive: number; send: number };
const none: Speed = { receive: 0, send: 0 };
const plus = (a: Speed, b: Speed): Speed => ({ receive: a.receive + b.receive, send: a.send + b.send });

/** A device on the map, and what it receives and sends in bits per second. */
type Spot = Speed & { key: string; device: Device; interface: string };

/** Bits per second of each interface, from two readings. */
function useLineRates() {
  const { data, dataUpdatedAt } = useInterfaces();
  const before = useRef<{ at: number; seen: Map<string, [number, number]> }>(undefined);
  const [rates, setRates] = useState(new Map<string, Speed>());
  useEffect(() => {
    if (!data) return;
    const seen = new Map(data.map((i): [string, [number, number]] => [i.name, [i.rxBytes, i.txBytes]]));
    const old = before.current;
    if (old && dataUpdatedAt > old.at) {
      const per = 8000 / (dataUpdatedAt - old.at);
      setRates(new Map([...seen].flatMap(([n, [rx, tx]]) => (old.seen.has(n) ? [[n, { receive: Math.max(0, rx - old.seen.get(n)![0]) * per, send: Math.max(0, tx - old.seen.get(n)![1]) * per }]] : []))));
    }
    before.current = { at: dataUpdatedAt, seen };
  }, [data, dataUpdatedAt]);
  return rates;
}

/** Everything on the map, measured every two seconds. */
function useSpots() {
  const devices = useFound();
  const traffic = useQuery({ queryKey: ["traffic"], queryFn: () => take(client.GET("/status/traffic")), refetchInterval: 2000 });
  const spots = new Map<string, Spot>();
  const byAddress = new Map<string, Spot>();
  // Those that are here come last, because an address can have had another device.
  for (const d of [...(devices.data ?? [])].sort((a, b) => Number(a.connected ?? true) - Number(b.connected ?? true))) {
    const s: Spot = { key: keyOf(d), device: d, interface: d.interface ?? "", ...none };
    if (d.connected !== false) spots.set(s.key, s);
    for (const a of d.addresses) byAddress.set(a, s);
  }
  for (const t of traffic.data ?? []) {
    let s = (t.mac ? spots.get(t.mac) : undefined) ?? byAddress.get(t.address);
    if (!s) s = { key: t.mac ?? t.address, device: { mac: t.mac, addresses: [t.address], interface: t.interface, name: t.name }, interface: t.interface, ...none };
    s.receive += t.receiveBitsPerSecond;
    s.send += t.sendBitsPerSecond;
    s.interface ||= t.interface;
    spots.set(s.key, s);
    byAddress.set(t.address, s);
  }
  return { spots: [...spots.values()], error: devices.error ?? traffic.error, pending: devices.isPending || traffic.isPending };
}

/** The order changes every half minute and not with each reading, so a click hits what it is meant for. */
function useOrder(spots: Spot[]) {
  const known = useRef({ at: 0, average: new Map<string, number>(), order: new Map<string, number>() });
  const k = known.current;
  const now = Date.now();
  for (const s of spots) k.average.set(s.key, (k.average.get(s.key) ?? s.receive + s.send) * 0.9 + (s.receive + s.send) * 0.1);
  if (now - k.at > 30_000 || spots.some((s) => !k.order.has(s.key))) {
    const busy = (s: Spot) => Math.round(Math.log2(1 + (k.average.get(s.key) ?? 0) / 10_000));
    const sorted = [...spots].sort((a, b) => busy(b) - busy(a) || titleOf(a.device).localeCompare(titleOf(b.device), undefined, { numeric: true }));
    k.order = new Map(sorted.map((s, i) => [s.key, i]));
    k.at = now;
  }
  return [...spots].sort((a, b) => k.order.get(a.key)! - k.order.get(b.key)!);
}

const Rates = ({ of, className = "" }: { of?: Speed; className?: string }) => (
  <span className={`flex gap-2.5 text-xs whitespace-nowrap tabular-nums ${className}`}>
    {of ? (
      <>
        <span className="flex items-center gap-0.5" title="Receives">
          <ArrowDown size={11} aria-label="receives" style={{ color: colors.receive }} /> {rate(of.receive)}
        </span>
        <span className="flex items-center gap-0.5" title="Sends">
          <ArrowUp size={11} aria-label="sends" style={{ color: colors.send }} /> {rate(of.send)}
        </span>
      </>
    ) : (
      <span className="text-soft">—</span>
    )}
  </span>
);

type Point = [x: number, y: number];
const curve = ([x1, y1]: Point, [x2, y2]: Point, by = 0) => `M${x1},${y1 + by}C${(x1 + x2) / 2},${y1 + by} ${(x1 + x2) / 2},${y2 + by} ${x2},${y2 + by}`;

/** A connection between two places. Dots run along it, faster and thicker with more traffic. */
function Wire({ from, to, speed, dim, chosen }: { from: Point; to: Point; speed: Speed; dim: boolean; chosen: boolean }) {
  const part = (n: number, color: string, by: number, back: boolean) => {
    if (n < 500) return null;
    const strength = Math.min(1, Math.max(0, (Math.log10(n) - 3) / 6)); // from 1 kbit/s to 1 Gbit/s
    return <path d={curve(from, to, by)} fill="none" stroke={color} strokeWidth={1.5 + strength * 3.5} strokeLinecap="round" className="flow" style={{ animationDuration: `${(2.4 - strength * 1.9).toFixed(2)}s`, animationDirection: back ? "reverse" : "normal" }} />;
  };
  return (
    <g opacity={dim ? 0.12 : 1} className="transition-opacity">
      <path d={curve(from, to)} fill="none" stroke={chosen ? "var(--color-accent)" : "var(--color-line-strong)"} strokeWidth={chosen ? 2 : 1} />
      {part(speed.receive, colors.receive, -2.5, false)}
      {part(speed.send, colors.send, 2.5, true)}
    </g>
  );
}

const row = 40;
const few = 8;
const widths = { line: 168, firewall: 132, network: 178 };

function Card({ x, y, width, height, dim, chosen, children }: { x: number; y: number; width: number; height: number; dim: boolean; chosen?: boolean; children: ReactNode }) {
  return (
    <div className={`az-card absolute flex min-w-0 flex-col justify-center overflow-hidden px-3 py-1.5 transition-opacity ${chosen ? "border-accent!" : ""} ${dim ? "opacity-35" : ""}`} style={{ left: x, top: y - height / 2, width, height }}>
      {children}
    </div>
  );
}

const Heading = ({ icon: Icon, children }: { icon: LucideIcon; children: ReactNode }) => (
  <span className="flex items-center gap-1.5 font-medium">
    <Icon size={15} aria-hidden className="shrink-0 text-soft" />
    <span className="truncate">{children}</span>
  </span>
);

/** The other side of the traffic of a device, for people. */
const purpose = (f: Flow) => f.app ?? (f.port ? `${f.protocol} ${f.port}` : f.protocol);

function Following({ spot, flows, pending, onClose }: { spot: Spot; flows: Flow[]; pending: boolean; onClose: () => void }) {
  const { operate } = useRights();
  const [adding, setAdding] = useState(false);
  const [correcting, setCorrecting] = useState(false);
  const [past, setPast] = useState<{ key: string; receive: number[]; send: number[] }>({ key: spot.key, receive: [], send: [] });
  const latest = useRef(spot);
  latest.current = spot;
  useEffect(() => {
    const take = () => setPast((p) => (p.key === latest.current.key ? { ...p, receive: [...p.receive, latest.current.receive].slice(-60), send: [...p.send, latest.current.send].slice(-60) } : { key: latest.current.key, receive: [latest.current.receive], send: [latest.current.send] }));
    take();
    const t = setInterval(take, 2000);
    return () => clearInterval(t);
  }, [spot.key]);
  const d = spot.device;
  const top = Math.max(1, ...past.receive, ...past.send);
  const address = d.addresses[0];
  return (
    <section aria-label={`Traffic of ${titleOf(d)}`} className="az-card self-start overflow-hidden">
      <header className="flex items-start gap-2.5 border-b border-line px-4 py-3">
        <KindIcon kind={d.kind} size={40} />
        <div className="min-w-0 flex-1">
          <h2 className="truncate font-semibold">{titleOf(d)}</h2>
          <p className="text-xs text-soft">{[whatOf(d), d.maker, d.user].filter(Boolean).join(" · ") || "Kind not known"}</p>
          <p className="mt-0.5 font-mono text-xs break-all text-soft">{address}</p>
          {d.link && <p className="mt-0.5 text-xs text-soft">Connected to {placeOf(d)}</p>}
        </div>
        <IconButton label="Stop following" onClick={onClose}>
          <X size={16} />
        </IconButton>
      </header>
      <div className="grid grid-cols-2 gap-4 border-b border-line px-4 py-3">
        {(["receive", "send"] as const).map((k) => (
          <div key={k} className="min-w-0">
            <p className="text-xs text-soft">{k === "receive" ? "Receives" : "Sends"}</p>
            <p className="font-semibold tabular-nums">{rate(spot[k])}</p>
            <Spark values={past.key === spot.key ? past[k] : []} color={colors[k]} top={top} />
          </div>
        ))}
      </div>
      <h3 className="px-4 pt-3 text-xs font-medium text-soft">Where its traffic goes now</h3>
      {flows.length === 0 && <p className="px-4 py-5 text-sm text-soft">{pending ? "Measuring…" : "Nothing at this moment. Traffic shows here as soon as there is some."}</p>}
      <ul className="max-h-[380px] overflow-y-auto py-1.5">
        {flows.map((f) => (
          <li key={`${f.peer} ${f.protocol} ${f.port} ${f.app}`}>
            <Link to={logPage([word("address", address ?? ""), word("address", f.peer)].join(" "))} title="Show it in the log" className="block px-4 py-1.5 text-ink! no-underline! hover:bg-hover">
              <span className="flex items-baseline justify-between gap-3">
                <span className="truncate font-medium">{purpose(f)}</span>
                <Rates of={{ receive: f.receiveBitsPerSecond, send: f.sendBitsPerSecond }} />
              </span>
              <span className="block truncate text-xs text-soft">
                {f.peerName ?? <span className="font-mono">{f.peer}</span>}
                {f.interface && <> through {f.interface}</>}
                {f.policy && <> · policy {f.policy}</>}
              </span>
            </Link>
          </li>
        ))}
      </ul>
      <div className="flex flex-wrap gap-2 border-t border-line px-4 py-3">
        {operate && (
          <Button look="main" onClick={() => setAdding(true)}>
            <Plus size={16} /> Add to object
          </Button>
        )}
        {operate && <Button onClick={() => setCorrecting(true)}>Correct what it is</Button>}
        {address && (
          <>
            <Link className="az-btn az-btn--secondary" to={`/live?${new URLSearchParams({ address })}`}>
              Connections
            </Link>
            <Link className="az-btn az-btn--secondary" to={logPage(word("address", address))}>
              Log
            </Link>
          </>
        )}
      </div>
      {adding && <AddToObject device={d} onClose={() => setAdding(false)} />}
      {correcting && <Correct device={d} onClose={() => setCorrecting(false)} />}
    </section>
  );
}

export function NetworkMap() {
  const [params, setParams] = useSearchParams();
  const wanted = params.get("device") ?? "";
  const status = useStatus();
  const map = useQuery({ queryKey: ["network-map"], queryFn: () => take(client.GET("/status/network-map")), refetchInterval: 15000 });
  const { spots, error, pending } = useSpots();
  const ordered = useOrder(spots);
  const lineRates = useLineRates();
  const chosen = wanted ? spots.find((s) => s.key === wanted || s.device.addresses.includes(wanted)) : undefined;
  const id = chosen && (chosen.device.mac ?? chosen.device.addresses[0]);
  const following = useQuery({ queryKey: ["device-traffic", id], queryFn: () => take(client.GET("/status/devices/traffic", { params: { query: { device: id! } } })), enabled: Boolean(id), refetchInterval: 2000 });
  const flows = (chosen && following.data) || [];
  const [open, setOpen] = useState<string[]>([]);
  const [search, setSearch] = useState("");
  const [width, setWidth] = useState(0);
  const frame = useRef<HTMLDivElement>(null);
  const ready = Boolean(map.data);
  useLayoutEffect(() => {
    if (!frame.current) return;
    const o = new ResizeObserver(([e]) => setWidth(Math.floor(e!.contentRect.width)));
    o.observe(frame.current);
    return () => o.disconnect();
  }, [ready]);
  const follow = (key: string) =>
    setParams((old) => {
      const q = new URLSearchParams(old);
      if (key) q.set("device", key);
      else q.delete("device");
      return q;
    }, { replace: true });

  if (!map.data) return map.error ? <Notice tone="bad">{map.error.message}</Notice> : <p className="text-soft">Loading…</p>;
  const { lines, networks } = map.data;
  const words = search.trim().toLowerCase();
  const matches = (s: Spot) => !words || [titleOf(s.device), s.device.maker, s.device.mac, s.device.user, placeOf(s.device), ...s.device.addresses].join(" ").toLowerCase().includes(words);

  // Where everything stands.
  const inner = Math.max(width, 760);
  const gap = Math.min(110, Math.max(30, (inner - 760) / 4));
  const x = { line: 0, firewall: widths.line + gap, network: widths.line + widths.firewall + 2 * gap, device: widths.line + widths.firewall + widths.network + 3 * gap };
  let y = 8;
  const groups = networks.map((n) => {
    const all = ordered.filter((s) => s.interface === n.interface && matches(s));
    const whole = open.includes(n.interface) || Boolean(words) || all.length <= few + 1;
    const shown = whole ? all : all.filter((s, i) => i < few || s === chosen);
    const rows = Math.max(shown.length + (whole ? (all.length > few + 1 && !words ? 1 : 0) : 1), 2);
    const top = y;
    y += rows * row + 22;
    return { n, all, shown, whole, top, middle: top + (rows * row) / 2, speed: all.reduce<Speed>(plus, none) };
  });
  const height = Math.max(y, lines.length * 92 + 16, 180);
  const middle = height / 2;
  const lineY = (i: number) => middle + (i - (lines.length - 1) / 2) * 92;

  // The way of the chosen device, from its own traffic alone.
  const known = (i?: string) => lines.some((l) => l.interface === i);
  const lineOf = (f: Flow) => (known(f.interface) ? f.interface : f.peerMac || networks.some((n) => n.interface === f.interface) ? undefined : lines[0]?.interface);
  const speedOf = (list: Flow[]) => list.reduce<Speed>((a, f) => plus(a, { receive: f.receiveBitsPerSecond, send: f.sendBitsPerSecond }), none);
  // What the chosen device receives, the other one sends.
  const turned = (s: Speed): Speed => ({ receive: s.send, send: s.receive });
  const withPeer = (s: Spot) => speedOf(flows.filter((f) => (f.peerMac ? f.peerMac === s.device.mac : s.device.addresses.includes(f.peer))));
  const active = (s: Speed) => s.receive + s.send > 0;
  const rightX = x.firewall + widths.firewall;

  const wires: ReactNode[] = [];
  lines.forEach((l, i) => {
    const mine = speedOf(flows.filter((f) => lineOf(f) === l.interface));
    wires.push(<Wire key={`line ${l.interface}`} from={[widths.line, lineY(i)]} to={[x.firewall, middle]} speed={chosen ? mine : (lineRates.get(l.interface) ?? none)} dim={Boolean(chosen) && !active(mine)} chosen={Boolean(chosen) && active(mine)} />);
  });
  const lit = new Set<string>();
  for (const g of groups) {
    const own = chosen?.interface === g.n.interface;
    let through = own ? { receive: chosen.receive, send: chosen.send } : none;
    for (const s of g.shown) if (chosen && s !== chosen && active(withPeer(s))) lit.add(s.key);
    if (chosen && !own) through = turned(speedOf(flows.filter((f) => f.interface === g.n.interface || g.all.some((s) => s.device.mac && s.device.mac === f.peerMac))));
    const part = own || active(through);
    wires.push(<Wire key={`net ${g.n.interface}`} from={[rightX, middle]} to={[x.network, g.middle]} speed={chosen ? through : g.speed} dim={Boolean(chosen) && !part} chosen={Boolean(chosen) && part} />);
    g.shown.forEach((s, i) => {
      const me = s === chosen;
      const speed = !chosen || me ? s : turned(withPeer(s));
      wires.push(<Wire key={`device ${s.key}`} from={[x.network + widths.network, g.middle]} to={[x.device, g.top + i * row + row / 2]} speed={speed} dim={Boolean(chosen) && !me && !lit.has(s.key)} chosen={me || lit.has(s.key)} />);
    });
  }
  const about = (n: Port) => n.description || n.zone || n.interface;
  const busiest = [...spots].filter((s) => s.receive + s.send > 1000).sort((a, b) => b.receive + b.send - a.receive - a.send).slice(0, 10);
  const elsewhere = spots.filter((s) => !networks.some((n) => n.interface === s.interface)).length;
  return (
    <>
      <PageHead title="Network map" about="What is on your network and where its traffic goes now. Choose a device to follow its traffic.">
        <input aria-label="Search the map" type="search" className="field w-64" placeholder="Name, maker or address" value={search} onChange={(e) => setSearch(e.target.value)} />
      </PageHead>
      <div className="mb-3 space-y-2 empty:hidden">
        {(error ?? following.error) && <Notice tone="bad">{(error ?? following.error)?.message}</Notice>}
        {wanted && !chosen && !pending && (
          <Notice tone="info">
            The device {wanted} is not connected now.{" "}
            <button type="button" className="text-link hover:underline" onClick={() => follow("")}>
              Show all traffic
            </button>
          </Notice>
        )}
      </div>
      <div className="grid gap-3 xl:grid-cols-[minmax(0,1fr)_340px]">
        <section aria-label="Map" className="az-card min-w-0 self-start">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-2">
            <Legend series={[{ label: "To the devices", color: colors.receive }, { label: "From the devices", color: colors.send }]} />
            <Link to="/devices" className="text-xs">
              All {spots.length} devices
            </Link>
          </div>
          <div className="overflow-x-auto p-4">
            <div ref={frame} className="relative" style={{ height, minWidth: 760 }}>
              {width > 0 && (
                <>
                  <svg aria-hidden width={inner} height={height} className="absolute inset-0">
                    {wires}
                  </svg>
                  {lines.map((l, i) => (
                    <Card key={l.interface} x={x.line} y={lineY(i)} width={widths.line} height={78} dim={Boolean(chosen) && !flows.some((f) => lineOf(f) === l.interface)}>
                      <Heading icon={Globe}>{lines.length > 1 ? l.description || l.interface : "Internet"}</Heading>
                      <span className="flex items-center gap-1.5 truncate text-xs text-soft">
                        <span className="font-mono">{l.interface}</span> {!l.up && <Tag tone="bad">down</Tag>}
                      </span>
                      <Rates of={chosen ? speedOf(flows.filter((f) => lineOf(f) === l.interface)) : lineRates.get(l.interface)} className="mt-1" />
                    </Card>
                  ))}
                  {lines.length === 0 && (
                    <p className="absolute w-40 text-xs text-soft" style={{ top: middle - 16 }}>
                      No line to the internet is set up or connected.
                    </p>
                  )}
                  <Card x={x.firewall} y={middle} width={widths.firewall} height={64} dim={false} chosen={Boolean(chosen)}>
                    <Heading icon={Shield}>{status.data?.hostname ?? "Firewall"}</Heading>
                    <span className="text-xs text-soft">{status.data ? `${status.data.connections.toLocaleString()} connections` : "Firewall"}</span>
                  </Card>
                  {groups.map(({ n, all, shown, whole, top, middle: at, speed }) => (
                    <div key={n.interface} role="group" aria-label={`Network ${about(n)}`}>
                      <Card x={x.network} y={at} width={widths.network} height={78} dim={Boolean(chosen) && chosen?.interface !== n.interface && !shown.some((s) => lit.has(s.key))}>
                        <Heading icon={Network}>{about(n)}</Heading>
                        <span className="truncate text-xs text-soft" title={[...n.networks, ...(n.equipment ?? []).map((e) => `through ${e}`)].join("\n")}>
                          <span className="font-mono">{n.interface}</span>
                          {n.equipment ? ` through ${n.equipment.join(", ")}` : n.networks[0] ? ` ${n.networks[0]}` : ""} {!n.up && <Tag tone="bad">down</Tag>}
                        </span>
                        <Rates of={speed} className="mt-1" />
                      </Card>
                      {shown.map((s, i) => (
                        <button
                          key={s.key}
                          type="button"
                          aria-pressed={s === chosen}
                          title={[titleOf(s.device), whatOf(s.device), s.device.maker, placeOf(s.device), ...s.device.addresses].filter(Boolean).join("\n")}
                          onClick={() => follow(s === chosen ? "" : s.key)}
                          className={`absolute flex items-center gap-2 rounded-md border bg-panel px-1.5 pr-2.5 text-left transition-opacity hover:bg-hover ${s === chosen || lit.has(s.key) ? "border-accent" : "border-line"} ${chosen && s !== chosen && !lit.has(s.key) ? "opacity-35 hover:opacity-100" : ""}`}
                          style={{ left: x.device, top: top + i * row + 3, width: Math.min(420, inner - x.device), height: row - 6 }}
                        >
                          <KindIcon kind={s.device.kind} size={26} />
                          <span className="min-w-0 flex-1 truncate">{titleOf(s.device)}</span>
                          {s.receive + s.send > 0 && (inner - x.device < 290 ? <span className="text-xs whitespace-nowrap text-soft tabular-nums">{rate(s.receive + s.send)}</span> : <Rates of={s} />)}
                        </button>
                      ))}
                      {(!whole || (all.length > few + 1 && !words)) && (
                        <button type="button" className="absolute text-xs text-link hover:underline" style={{ left: x.device + 10, top: top + shown.length * row + 10 }} onClick={() => setOpen(whole ? open.filter((o) => o !== n.interface) : [...open, n.interface])}>
                          {whole ? "Show fewer" : `${all.length - shown.length} more devices`}
                        </button>
                      )}
                      {all.length === 0 && (
                        <p className="absolute text-xs text-soft" style={{ left: x.device + 10, top: at - 8 }}>
                          {pending ? "Loading…" : words ? "Nothing matches" : "No devices connected"}
                        </p>
                      )}
                    </div>
                  ))}
                  {networks.length === 0 && (
                    <p className="absolute text-xs text-soft" style={{ left: x.network, top: middle - 8 }}>
                      No inside network has an address yet.
                    </p>
                  )}
                </>
              )}
            </div>
          </div>
          {elsewhere > 0 && <p className="border-t border-line px-4 py-2 text-xs text-soft">{elsewhere === 1 ? "One device is" : `${elsewhere} devices are`} connected in another way, such as a VPN, and not on this map.</p>}
        </section>
        {chosen ? (
          <Following key={chosen.key} spot={chosen} flows={flows} pending={following.isPending} onClose={() => follow("")} />
        ) : (
          <Panel title="Busiest now" className="self-start">
            <Ranking
              empty={pending ? "Measuring…" : "All is quiet."}
              rows={busiest.map((s) => ({ key: s.key, label: titleOf(s.device), value: s.receive + s.send, text: rate(s.receive + s.send), title: `Receives ${rate(s.receive)}, sends ${rate(s.send)}`, hint: "Follows its traffic", to: () => follow(s.key) }))}
            />
          </Panel>
        )}
      </div>
    </>
  );
}
