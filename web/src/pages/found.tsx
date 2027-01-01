import { useQuery } from "@tanstack/react-query";
import { Activity, Cctv, CircleHelp, Gamepad2, Laptop, Lightbulb, type LucideIcon, Pencil, Plus, Printer, RefreshCw, Router, Server, Settings2, Smartphone, Speaker, Tablet, Tv } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import type { components } from "../schema";
import { ApiError, client, type Config, take, useDraft, useEdit, useRights } from "../api";
import { Editor, type Field, type Item } from "../form";
import { users } from "../objects";
import { live } from "../scope";
import { Button, Cell, Choice, Dialog, IconButton, Notice, Panel, Table, Tag, when } from "../ui";

export type Device = components["schemas"]["DeviceStatus"];
export type DeviceKind = components["schemas"]["DeviceKind"];
type DeviceSystem = components["schemas"]["DeviceSystem"];

export const systems: Record<DeviceSystem, string> = { android: "Android", ios: "iOS or iPadOS", macos: "macOS", windows: "Windows", linux: "Linux", chromeos: "ChromeOS" };
export const kinds: Record<DeviceKind, { label: string; icon: LucideIcon; color: string }> = {
  phone: { label: "Phone", icon: Smartphone, color: "var(--color-kind-personal)" },
  tablet: { label: "Tablet", icon: Tablet, color: "var(--color-kind-personal)" },
  computer: { label: "Computer", icon: Laptop, color: "var(--color-kind-personal)" },
  server: { label: "Server or storage", icon: Server, color: "var(--color-kind-work)" },
  printer: { label: "Printer", icon: Printer, color: "var(--color-kind-work)" },
  tv: { label: "TV", icon: Tv, color: "var(--color-kind-media)" },
  speaker: { label: "Speaker", icon: Speaker, color: "var(--color-kind-media)" },
  camera: { label: "Camera", icon: Cctv, color: "var(--color-kind-home)" },
  console: { label: "Game console", icon: Gamepad2, color: "var(--color-kind-media)" },
  "smart-home": { label: "Smart home", icon: Lightbulb, color: "var(--color-kind-home)" },
  network: { label: "Network equipment", icon: Router, color: "var(--color-kind-network)" },
};
export const kindOptions = () => Object.entries(kinds).map(([value, k]) => ({ value, label: k.label }));
export const systemOptions = () => Object.entries(systems).map(([value, label]) => ({ value, label }));
export const kindFields: Field[] = [
  { key: "kind", label: "Kind", type: "choice", none: "What the firewall finds out", options: kindOptions },
  { key: "system", label: "Operating system", type: "choice", none: "What the firewall finds out", options: systemOptions },
];
/** What a device is, for people. */
export const whatOf = (d: Device) => [d.model ?? (d.kind && kinds[d.kind].label), d.system && systems[d.system]].filter(Boolean).join(" · ");

export function KindIcon({ kind, size = 32 }: { kind?: DeviceKind; size?: number }) {
  const k = kind && kinds[kind];
  const Icon = k ? k.icon : CircleHelp;
  const color = k ? k.color : "var(--color-soft)";
  return (
    <span role="img" aria-label={k ? k.label : "Kind not known"} title={k ? k.label : "Kind not known"} className="inline-flex shrink-0 items-center justify-center rounded-md" style={{ width: size, height: size, color, background: `color-mix(in oklab, ${color} 16%, transparent)` }}>
      <Icon size={Math.round(size * 0.62)} aria-hidden />
    </span>
  );
}

export const useFound = () => useQuery({ queryKey: ["devices"], queryFn: () => take(client.GET("/status/devices")), refetchInterval: 10000, enabled: live });

/** Where a switch or access point says that a device is connected. */
export const placeOf = (d: Device) => d.link && [d.link.wifi && `Wi-Fi ${d.link.wifi}`, d.link.equipment ?? d.link.controller, d.link.port && `port ${d.link.port}`].filter(Boolean).join(", ");

export const keyOf = (d: Device) => d.mac ?? d.addresses[0] ?? "";
export const titleOf = (d: Device) => d.name ?? d.maker ?? d.addresses[0] ?? d.mac ?? "Unknown";
export const mapPage = (d: Device) => `/map?${new URLSearchParams({ device: keyOf(d) })}`;

/** A name that the configuration takes, made from what the device is called. */
const nameFrom = (s: string) => s.normalize("NFKD").replace(/[\u0300-\u036f'’]/g, "").replace(/[^A-Za-z0-9_-]+/g, "-").replace(/^[^A-Za-z]+|-+$/g, "").slice(0, 31);

const nameOf = (d: Device) => nameFrom(d.name ?? [d.maker, d.kind].filter(Boolean).join(" "));

/** The entry of the configuration for a device that was found. */
const entryOf = (c: Config, d: Device) => {
  const plain = (m: string) => m.toLowerCase().replaceAll("-", ":");
  return c.devices.find((x) => (d.mac && x.macs?.some((m) => plain(m) === d.mac)) || (!d.mac && x.addresses?.some((a) => d.addresses.includes(a))));
};
const objectsOf = (c: Config, name?: string) => (name ? c.addresses.filter((a) => a.type === "device" && a.devices?.includes(name)).map((a) => a.name) : []);
/** Objects that take a device by what it is. */
const fitting = (c: Config, d: Device, known = entryOf(c, d)) => {
  const kind = known?.kind ?? d.detectedKind ?? d.kind;
  const system = known?.system ?? d.detectedSystem ?? d.system;
  const fits = <T,>(wanted: T[] | undefined, is?: T) => !wanted?.length || (is !== undefined && wanted.includes(is));
  return c.addresses.filter((a) => a.type === "device" && (a.kinds?.length || a.systems?.length) && fits(a.kinds, kind) && fits(a.systems, system)).map((a) => a.name);
};

/** Corrects what a device is. This is a setting of the named device, so it holds in every object. */
export function Correct({ device, onClose }: { device: Device; onClose: () => void }) {
  const draft = useDraft();
  const edit = useEdit();
  if (!draft.data) return null;
  const { config } = draft.data;
  const known = entryOf(config, device);
  const found = { kind: known?.kind ? device.detectedKind : device.kind, system: known?.system ? device.detectedSystem : device.system };
  const by = (label?: string) => (label ? `What the firewall found: ${label}` : "What the firewall finds out");
  const fields: Field[] = [
    ...(known ? [] : [{ key: "name", label: "Name of the device", help: "Letters, digits, dashes and underscores" } satisfies Field]),
    { ...kindFields[0]!, none: by(found.kind && kinds[found.kind].label) },
    { ...kindFields[1]!, none: by(found.system && systems[found.system]) },
  ];
  return (
    <Editor
      title={`What is ${titleOf(device)}?`}
      fields={fields}
      initial={{ name: known?.name ?? nameOf(device), kind: known?.kind, system: known?.system }}
      config={config}
      onClose={onClose}
      onSave={async (i) => {
        const name = known?.name ?? String(i.name ?? "").trim();
        if (!name) throw new ApiError("Enter: name of the device", 0);
        if (!known && config.devices.some((d) => d.name === name)) throw new ApiError(`There is another device named ${name}`, 0);
        await edit.mutateAsync((c) => {
          let d = c.devices.find((x) => x.name === name);
          if (!d) c.devices.push((d = { name, ...(device.mac ? { macs: [device.mac] } : { addresses: device.addresses }) }));
          for (const k of ["kind", "system"] as const) {
            delete d[k];
            if (i[k]) Object.assign(d, { [k]: i[k] });
          }
        });
      }}
    >
      <p className="text-sm text-soft">Your choice wins over what the firewall finds out, on the map and in every object that takes devices by their kind or system. It works after the commit.</p>
    </Editor>
  );
}

/** Puts a device into an address object, and gives it a name first if it has none. */
export function AddToObject({ device, onClose }: { device: Device; onClose: () => void }) {
  const draft = useDraft();
  const edit = useEdit();
  const [done, setDone] = useState("");
  if (!draft.data) return null;
  const { config } = draft.data;
  const known = entryOf(config, device);
  const suggested = known?.name ?? nameOf(device);
  const already = objectsOf(config, known?.name);
  const taken = new Set([...config.addresses, ...(config.subnets ?? []), ...(config.allocations ?? [])].map((x) => x.name));
  const free = (n: string) => {
    if (!n || !taken.has(n)) return n;
    for (let i = 2; ; i++) if (!taken.has(`${n.slice(0, 28)}-${i}`)) return `${n.slice(0, 28)}-${i}`;
  };
  if (done)
    return (
      <Dialog title="Ready for policies" onClose={onClose}>
        <Notice tone="good">
          The object <strong>{done}</strong> now holds this device. Choose it as the source or destination of a policy, or anywhere else that takes an address object.
        </Notice>
        <p className="mt-3 text-sm text-soft">It is in the draft. Commit it with the button at the top of the page.</p>
        <div className="mt-5 flex justify-end gap-2">
          <Button onClick={onClose}>Close</Button>
          <Link to="/policies" className="az-btn az-btn--primary" onClick={onClose}>
            Go to policies
          </Link>
        </div>
      </Dialog>
    );
  const fields: Field[] = [
    ...(known ? [] : [{ key: "name", label: "Name of the device", help: "Letters, digits, dashes and underscores" }, { key: "user", label: "Belongs to", type: "choice", none: "Nobody", options: users } satisfies Field]),
    {
      key: "object",
      label: "Object",
      type: "choice",
      none: "A new object",
      options: (c) =>
        c.addresses
          .filter((a) => (a.type === "device" && !already.includes(a.name)) || a.type === "group")
          .map((a) => ({ value: a.name, label: a.type === "group" ? `${a.name} (group)` : a.name })),
      help: "An object can hold several devices, such as all televisions",
    },
    { key: "fresh", label: "Name of the new object", show: (i) => !i.object, help: "Policies show this name" },
  ];
  const save = async (item: Item) => {
    const name = known?.name ?? String(item.name ?? "").trim();
    const into = String(item.object ?? "");
    const fresh = String(item.fresh ?? "").trim() || name;
    if (!name) throw new ApiError("Enter: name of the device", 0);
    if (!known && config.devices.some((d) => d.name === name)) throw new ApiError(`There is another device named ${name}`, 0);
    if (!into && taken.has(fresh)) throw new ApiError(`${fresh} already exists. Choose it in the menu, or enter another name`, 0);
    await edit.mutateAsync((c) => {
      if (!known) c.devices.push({ name, ...(device.mac ? { macs: [device.mac] } : { addresses: device.addresses }), ...(item.user ? { user: String(item.user) } : {}) });
      const target = c.addresses.find((a) => a.name === into);
      if (target?.type === "device") {
        target.devices = [...(target.devices ?? []), name];
        return;
      }
      // A group holds objects, so the device gets one of its own first.
      let own = target && objectsOf(c, name).find((n) => c.addresses.find((a) => a.name === n)?.devices?.length === 1);
      if (!own) {
        own = target ? free(name) : fresh;
        c.addresses.push({ name: own, type: "device", devices: [name] });
      }
      if (target && !target.members?.includes(own)) target.members = [...(target.members ?? []), own];
    });
    setDone(into || fresh);
  };
  return (
    // Saving shows what to do next instead of closing.
    <Editor title={`Add ${titleOf(device)} to an object`} fields={fields} initial={{ name: suggested, fresh: free(suggested) }} config={config} onClose={() => (edit.isPending ? undefined : onClose())} onSave={async (i) => { await save(i); return new Promise(() => {}); }}>
      <div className="space-y-3">
        <p className="text-sm text-soft">
          {[device.maker, device.mac, ...device.addresses].filter(Boolean).join(" · ")}
          {already.length > 0 && <> · already in {already.join(", ")}</>}
        </p>
        {device.privateAddress && !known && (
          <Notice tone="warn">This device uses a made-up hardware address and can change it, and policies would then no longer recognise it. In its Wi-Fi settings, turn off the private or random address for this network.</Notice>
        )}
      </div>
    </Editor>
  );
}

const settings: Field[] = [
  { key: "disabled", label: "Do not look for devices", type: "check", help: "Also forgets those that were found" },
  { key: "listenOnly", label: "Only notice devices that use the firewall", type: "check", show: (i) => !i.disabled, help: "Does not search the networks, and does not ask devices for their name" },
  { key: "report", label: "Report devices that were never seen before", type: "check", show: (i) => !i.disabled, help: "In the log, and with alerts about the event device" },
  { key: "forgetDays", label: "Forget devices after this many days away", type: "number", placeholder: "30", show: (i) => !i.disabled },
];

export function DetectionSettings() {
  const draft = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const [open, setOpen] = useState(false);
  if (!operate || !draft.data) return null;
  return (
    <>
      <Button onClick={() => setOpen(true)}>
        <Settings2 size={16} /> Detection settings
      </Button>
      {open && (
        <Editor
          title="Detection settings"
          fields={settings}
          initial={(draft.data.config.deviceDetection ?? {}) as Item}
          config={draft.data.config}
          problems={draft.data.problems}
          path={["deviceDetection"]}
          onClose={() => setOpen(false)}
          onSave={(v) =>
            edit.mutateAsync((c) => {
              const kept = Object.fromEntries(Object.entries(v).filter(([, x]) => x !== undefined && x !== ""));
              if (Object.keys(kept).length) c.deviceDetection = kept;
              else delete c.deviceDetection;
            })
          }
        />
      )}
    </>
  );
}

type Show = "here" | "away" | "all";
const day = 24 * 3600 * 1000;

/** The devices that the firewall found, with a button to use each in policies. */
export function Found() {
  const seen = useFound();
  const draft = useDraft();
  const { operate } = useRights();
  const [show, setShow] = useState<Show>("here");
  const [zone, setZone] = useState("");
  const [kind, setKind] = useState("");
  const [search, setSearch] = useState("");
  const [adding, setAdding] = useState<Device | null>(null);
  const [correcting, setCorrecting] = useState<Device | null>(null);
  const [system, setSystem] = useState("");
  const [looking, setLooking] = useState("");
  const all = seen.data ?? [];
  const words = search.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const found = all.filter((d) => {
    const text = [d.name, d.hostname, d.maker, d.model, d.mac, d.user, d.interface, placeOf(d), ...d.addresses].join(" ").toLowerCase();
    return (!zone || d.zone === zone) && (!kind || (d.kind ?? "none") === kind) && (!system || d.system === system) && words.every((w) => text.includes(w));
  });
  // One without a hardware address is there now, such as over a VPN.
  const here = found.filter((d) => d.connected !== false);
  const away = found.filter((d) => d.connected === false);
  const shown = [...(show === "here" ? here : show === "away" ? away : found)].sort((a, b) => titleOf(a).localeCompare(titleOf(b), undefined, { numeric: true }));
  const oldest = Math.min(...all.map((d) => Date.parse(d.firstSeen ?? "")).filter((t) => !Number.isNaN(t)));
  /** Seen for the first time, by a firewall that knows its network. */
  const isNew = (d: Device) => d.firstSeen !== undefined && Date.now() - Date.parse(d.firstSeen) < day && Date.parse(d.firstSeen) - oldest > 3600 * 1000;
  const zones = [...new Set(all.flatMap((d) => d.zone ?? []))].sort();
  const config = draft.data?.config;
  const off = config?.deviceDetection?.disabled;
  const look = async () => {
    try {
      await take(client.POST("/status/devices/search"));
      setLooking("Looking. New devices appear here within a minute.");
    } catch (e) {
      setLooking((e as Error).message);
    }
    setTimeout(() => setLooking(""), 15000);
  };
  return (
    <Panel title="On your network" className="mb-6">
      <div className="flex flex-wrap items-center gap-3 border-b border-line px-4 py-2">
        <Choice label="Show devices" value={show} onChange={setShow} options={[{ value: "here", label: "Connected", count: here.length }, { value: "away", label: "Away", count: away.length }, { value: "all", label: "All", count: found.length }]} />
        <select aria-label="Zone" className="field w-auto max-md:w-full" value={zone} onChange={(e) => setZone(e.target.value)}>
          <option value="">All zones</option>
          {zones.map((z) => (
            <option key={z}>{z}</option>
          ))}
        </select>
        <select aria-label="Kind" className="field w-auto max-md:w-full" value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="">All kinds</option>
          {Object.entries(kinds).filter(([k]) => all.some((d) => d.kind === k)).map(([k, x]) => (
            <option key={k} value={k}>
              {x.label}
            </option>
          ))}
          <option value="none">Not known</option>
        </select>
        <select aria-label="Operating system" className="field w-auto max-md:w-full" value={system} onChange={(e) => setSystem(e.target.value)}>
          <option value="">All systems</option>
          {systemOptions().filter((o) => all.some((d) => d.system === o.value)).map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
        <input aria-label="Search devices" type="search" className="field min-w-36 flex-1" placeholder="Name, maker or address" value={search} onChange={(e) => setSearch(e.target.value)} />
        {operate && !off && (
          <Button onClick={() => void look()}>
            <RefreshCw size={16} /> Look now
          </Button>
        )}
      </div>
      {(seen.error || looking) && (
        <div className="px-4 pt-3">
          <Notice tone={seen.error ? "bad" : "info"}>{seen.error?.message ?? looking}</Notice>
        </div>
      )}
      <Table sorts filtered head={["Device", "Maker", "Network", "Addresses", "User", "Seen", "Objects", ""]} empty={off ? "The firewall does not look for devices. Turn it on in the detection settings." : words.length || zone || kind || system ? "Nothing matches." : show === "away" ? "All known devices are connected." : seen.isPending ? "Loading…" : "No device found yet. The first search takes a minute."}>
        {shown.map((d) => {
          const known = config && entryOf(config, d);
          const objects = config ? [...new Set([...objectsOf(config, known?.name), ...fitting(config, d, known)])] : [];
          return (
            <tr key={keyOf(d)} className={d.connected === false ? "opacity-60" : ""}>
              <Cell>
                <span className="flex items-center gap-2.5">
                  <KindIcon kind={d.kind} />
                  <span className="min-w-0">
                    <span className="flex flex-wrap items-center gap-x-2 font-medium">
                      {titleOf(d)} {isNew(d) && <Tag tone="good">new</Tag>}
                    </span>
                    <span className="block text-xs text-soft">
                      {whatOf(d) || "Kind not known"}
                      {(d.detectedKind || d.detectedSystem) && " · corrected"}
                    </span>
                  </span>
                </span>
              </Cell>
              <Cell>{d.maker ?? (d.privateAddress ? <span className="text-soft" title="The device made up its hardware address, so its maker is not known">private address</span> : "—")}</Cell>
              <Cell>
                {d.zone ?? "—"}
                {d.interface && <span className="block font-mono text-xs text-soft">{d.interface}</span>}
                {d.link && <span className="block text-xs text-soft">{placeOf(d)}</span>}
              </Cell>
              <Cell className="font-mono text-xs">
                {d.addresses.slice(0, 3).map((a) => (
                  <div key={a}>{a}</div>
                ))}
                {d.addresses.length > 3 && <div title={d.addresses.slice(3).join("\n")}>and {d.addresses.length - 3} more</div>}
                <div className="text-soft">{d.mac}</div>
              </Cell>
              <Cell>
                {d.user ?? "—"} {d.source && d.source !== "device" && <Tag>{d.source}</Tag>}
              </Cell>
              <Cell sort={d.connected === false ? d.lastSeen : "9"} className="whitespace-nowrap">{d.connected === false ? (d.lastSeen ? when(d.lastSeen) : "—") : "now"}</Cell>
              <Cell>
                <span className="flex flex-wrap gap-1">{objects.length ? objects.map((o) => <Tag key={o} mono>{o}</Tag>) : "—"}</span>
              </Cell>
              <Cell className="w-0 py-1">
                <span className="flex items-center justify-end gap-1">
                  {d.connected !== false && (
                    <Link to={mapPage(d)} aria-label={`Follow the traffic of ${titleOf(d)}`} title="Follow its traffic on the map" className="az-iconbtn">
                      <Activity size={16} />
                    </Link>
                  )}
                  {operate && (
                    <IconButton label={`Correct what ${titleOf(d)} is`} onClick={() => setCorrecting(d)}>
                      <Pencil size={16} />
                    </IconButton>
                  )}
                  {operate &&
                    (objects.length ? (
                      <IconButton label={`Add ${titleOf(d)} to another object`} onClick={() => setAdding(d)}>
                        <Plus size={16} />
                      </IconButton>
                    ) : (
                      <Button look="quiet" aria-label={`Add ${titleOf(d)} to an object`} className="whitespace-nowrap" onClick={() => setAdding(d)}>
                        <Plus size={16} /> Add to object
                      </Button>
                    ))}
                </span>
              </Cell>
            </tr>
          );
        })}
      </Table>
      {adding && <AddToObject device={adding} onClose={() => setAdding(null)} />}
      {correcting && <Correct device={correcting} onClose={() => setCorrecting(null)} />}
    </Panel>
  );
}
