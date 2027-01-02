import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ScanSearch } from "lucide-react";
import { Fragment, useEffect, useState } from "react";
import { Select } from "../picker";
import type { components } from "../schema";
import { client, type Config, take, useDraft, useEdit, useRights } from "../api";
import { CollectionPage } from "../collection";
import { Editor, type Field, type Item } from "../form";
import { live } from "../scope";
import { Button, Cell, Dialog, Notice, Panel, Switch, Table, Tag } from "../ui";
import { descriptionField, disabledField, nameField } from "./collections";

type Status = components["schemas"]["ControllerStatus"];
type Equipment = components["schemas"]["ControllerEquipment"];
type Interface = components["schemas"]["ControllerInterface"];
type Scan = components["schemas"]["ControllerScan"];
type Finding = components["schemas"]["ControllerFinding"];
type Result = components["schemas"]["ControllerResult"];

const makers: Record<string, string> = { unifi: "UniFi Network", omada: "TP-Link Omada", mikrotik: "MikroTik", openwrt: "OpenWrt", sonic: "SONiC", meraki: "Cisco Meraki", nebula: "Zyxel Nebula", aruba: "HPE Aruba Networking Central", ruckus: "RUCKUS One", snmp: "Generic switch (SNMP)" };
const states: Record<Status["state"], ["good" | "bad" | "plain", string]> = { connected: ["good", "link up"], fault: ["bad", "fault"], starting: ["plain", "connecting"], off: ["plain", "off"] };
const is = (...types: string[]) => (i: Item) => types.includes(String(i.type));

const fields: Field[] = [
  { key: "type", label: "Vendor", type: "choice", options: () => Object.entries(makers).map(([value, label]) => ({ value, label })), help: "For MikroTik, OpenWrt, SONiC and SNMP, add each device by itself. The VLANs of Aruba, RUCKUS and SNMP are only read" },
  nameField,
  { key: "address", label: "Address", net: {}, placeholder: "192.168.1.5", show: is("unifi", "omada", "mikrotik", "openwrt", "sonic", "snmp"), help: "Of its web interface. Add a port if it is not the usual one, such as 192.168.1.5:8443" },
  { key: "address", label: "Address", placeholder: "The usual one", show: is("meraki", "nebula"), more: true, help: "Of the API, for regions with their own, such as api.meraki.cn" },
  { key: "address", label: "Address", placeholder: "de1.api.central.arubanetworks.com", show: is("aruba"), help: "Of the API in your region" },
  { key: "address", label: "Address", placeholder: "api.eu.ruckus.cloud", show: is("ruckus"), help: "Of the API in your region. api.ruckus.cloud is North America" },
  { key: "key", label: "API key", type: "password", show: is("unifi"), help: "Made by an administrator of the site. On a current UniFi console it is all that the firewall needs" },
  { key: "username", label: "Username", show: is("unifi"), help: "Only without an API key, or if the check asks for it. A local account that may change settings, without a second factor" },
  { key: "username", label: "Username", show: is("mikrotik", "openwrt", "sonic"), help: "A local account that may change settings, without a second factor" },
  { key: "password", label: "Password", type: "password", show: is("unifi", "mikrotik", "openwrt", "sonic") },
  { key: "username", label: "Username", show: is("snmp"), help: "Of SNMP version 3, with SHA and AES. To turn ports on and off, it needs the right to write" },
  { key: "password", label: "Password", type: "password", show: is("snmp"), help: "The same for signing in and for encryption" },
  { key: "key", label: "Community", type: "password", show: is("snmp"), help: "Instead of a user, for switches that only have version 2c. It crosses the network unencrypted" },
  { key: "key", label: "API key or client secret", type: "password", show: is("omada") },
  { key: "key", label: "API key", type: "password", show: is("meraki", "nebula") },
  { key: "clientId", label: "Client ID", show: is("omada"), help: "Only with a client secret. Empty with an API key" },
  { key: "clientId", label: "Client ID", show: is("aruba", "ruckus") },
  { key: "key", label: "Client secret", type: "password", show: is("aruba", "ruckus") },
  { key: "site", label: "Tenant ID", show: is("ruckus") },
  { key: "site", label: "Network", placeholder: "The first", show: is("meraki") },
  { key: "site", label: "Site", placeholder: "The first", show: is("unifi", "omada", "nebula", "aruba"), more: true },
  { key: "certificate", label: "Certificate fingerprint (SHA-256)", placeholder: "Only a valid certificate", more: true, help: "The check fills it in when you accept the certificate" },
  { key: "skip", label: "Ignored differences", type: "list", more: true, help: "Those you left out in the check" },
  { ...descriptionField, more: true },
  disabledField,
];

export const useControllers = () => useQuery({ queryKey: ["controllers"], queryFn: () => take(client.GET("/status/controllers")), refetchInterval: 10000, enabled: live });

const entryOf = (c: Config, name: string) => c.controllers?.find((x) => x.name === name);

/** Compares the settings of a controller with what this firewall needs, and changes those that are chosen. */
function Check({ name, onClose }: { name: string; onClose: () => void }) {
  const edit = useEdit();
  const cache = useQueryClient();
  const draft = useDraft();
  const [scan, setScan] = useState<Scan>();
  const [chosen, setChosen] = useState<string[]>([]);
  const [results, setResults] = useState<Result[]>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("Reading configuration…");
  const work = async (what: string, run: () => Promise<unknown>) => {
    setBusy(what);
    setError("");
    try {
      await run();
    } catch (e) {
      setError((e as Error).message);
    }
    setBusy("");
  };
  const look = async () => {
    const s = await take(client.POST("/controllers/{name}/scan", { params: { path: { name } } }));
    setScan(s);
    setChosen(s.findings.filter((f) => f.advised).map((f) => f.id));
  };
  useEffect(() => void work("Reading configuration…", look), [name]);
  const accept = () =>
    work("Reading configuration…", async () => {
      await edit.mutateAsync((c) => void (entryOf(c, name)!.certificate = scan!.certificate));
      await look();
    });
  // Those just changed are looked at again.
  const findings = (results && busy ? undefined : scan?.findings) ?? [];
  const change = () =>
    work("Applying changes…", async () => {
      const possible = findings.filter((f) => f.change);
      const left = possible.filter((f) => !chosen.includes(f.id)).map((f) => f.id);
      const done = await take(client.POST("/controllers/{name}/changes", { params: { path: { name } }, body: { changes: chosen } }));
      setResults(done);
      // The draft may have changed too. What was left out stays left out next time.
      await cache.refetchQueries({ queryKey: ["draft"] });
      const before = (draft.data && entryOf(draft.data.config, name)?.skip) ?? [];
      const skip = [...new Set([...before.filter((id) => !chosen.includes(id)), ...left])].sort();
      if (skip.join() !== [...before].sort().join())
        await edit.mutateAsync((c) => {
          const x = entryOf(c, name)!;
          if (skip.length) x.skip = skip;
          else delete x.skip;
        });
      await look();
      await cache.invalidateQueries({ queryKey: ["controllers"] });
    });
  const row = (f: Finding) => (
    <li key={f.id} className="flex gap-3 border-b border-line py-2.5 last:border-0">
      {f.change ? (
        <input type="checkbox" id={`change-${f.id}`} className="mt-1 size-4 shrink-0 accent-accent" checked={chosen.includes(f.id)} disabled={Boolean(busy)} onChange={(e) => setChosen(e.target.checked ? [...chosen, f.id] : chosen.filter((c) => c !== f.id))} />
      ) : (
        <span className="w-4 shrink-0" />
      )}
      <div className="min-w-0 flex-1">
        <label htmlFor={`change-${f.id}`} className="font-medium">
          {f.title}
        </label>{" "}
        {!f.change && <Tag>manual</Tag>}
        <p className="text-sm">
          <span className="text-soft">Now:</span> {f.now} <span className="ml-3 text-soft">{f.change ? "Then:" : "To do:"}</span> {f.wanted}
        </p>
        <p className="text-xs text-soft">{f.why}</p>
        {f.risk && <p className="text-xs text-warn">{f.risk}</p>}
      </div>
    </li>
  );
  const sides = [
    { side: "controller", title: `On ${name}`, about: "These work at once." },
    { side: "firewall", title: "On this firewall", about: "These go into the draft. Commit them afterwards." },
  ];
  const failed = results?.filter((r) => !r.done) ?? [];
  return (
    <Dialog title={`Check ${name}`} onClose={onClose} wide>
      <div className="space-y-4">
        {error && <Notice tone="bad">{error}</Notice>}
        {busy && <p className="text-soft">{busy}</p>}
        {scan && !scan.trusted && !busy && (
          <>
            <Notice tone="warn">
              It shows a certificate that this firewall does not know. That is normal for a controller in your own network. Accept it only if you are sure that this is your controller. The password has not been sent yet.
            </Notice>
            <p className="text-sm">
              Fingerprint (SHA-256): <span className="font-mono text-xs break-all">{scan.certificate}</span>
            </p>
          </>
        )}
        {results && (
          <Notice tone={failed.length ? "warn" : "good"}>
            {results.length - failed.length} of {results.length} settings changed.
            {failed.map((r) => (
              <span key={r.id} className="block">
                {r.title}: {r.error}
              </span>
            ))}
          </Notice>
        )}
        {scan?.trusted && (
          <p className="text-sm text-soft">
            {[scan.product, scan.version].filter(Boolean).join(" ")} · {scan.equipment === 1 ? "one switch or access point" : `${scan.equipment} switches and access points`} · {scan.devices === 1 ? "one connected device" : `${scan.devices} connected devices`}
          </p>
        )}
        {scan?.trusted && findings.length === 0 && !busy && <Notice tone="good">Everything fits this firewall.</Notice>}
        {findings.length > 0 && !results && <p className="text-sm">{findings.some((f) => f.change) ? "These settings differ from what this firewall needs to work well with it. It changes those with a tick. Untick what you want to keep." : "The firewall can't change these for you:"}</p>}
        {sides.map(({ side, title, about }) => {
          const list = findings.filter((f) => f.side === side);
          return (
            list.length > 0 && (
              <section key={side} aria-label={title}>
                <h3 className="font-semibold">{title}</h3>
                {list.some((f) => f.change) && <p className="text-xs text-soft">{about}</p>}
                <ul>{list.map(row)}</ul>
              </section>
            )
          );
        })}
      </div>
      <div className="mt-4 flex justify-end gap-2">
        <Button onClick={onClose}>{results || !findings.some((f) => f.change) ? "Close" : "Change nothing"}</Button>
        {scan && !scan.trusted && (
          <Button look="main" disabled={Boolean(busy)} onClick={() => void accept()}>
            Accept this certificate
          </Button>
        )}
        {findings.some((f) => f.change) && (
          <Button look="main" disabled={Boolean(busy) || !chosen.length} onClick={() => void change()}>
            Change {chosen.length === 1 ? "one setting" : `${chosen.length} settings`}
          </Button>
        )}
      </div>
    </Dialog>
  );
}

/** Adding one goes straight on to the check. */
function Add({ config, onClose, onDone }: { config: Config; onClose: () => void; onDone: (name: string) => void }) {
  const edit = useEdit();
  const [added, setAdded] = useState("");
  if (added) return <Check name={added} onClose={() => onDone(added)} />;
  return (
    <Editor
      title="Add controller"
      fields={fields}
      initial={{ name: "", type: "unifi", address: "" }}
      config={config}
      keyField="name"
      of="controllers"
      taken={(config.controllers ?? []).map((c) => c.name)}
      onClose={onClose}
      onSave={async (i) => {
        await edit.mutateAsync((c) => void (c.controllers ??= []).push(i as NonNullable<Config["controllers"]>[number]));
        if (!live) return;
        setAdded(String(i.name));
        return new Promise(() => {});
      }}
    />
  );
}

/** Chooses a VLAN that the controller has. It works at once. */
function Vlan({ of, vlan, label, save }: { of: Status; vlan: number; label: string; save: (vlan: number) => Promise<unknown> }) {
  const cache = useQueryClient();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const networks = [{ name: "No number", vlan: 0 }, ...of.networks.filter((n) => n.vlan > 0).sort((a, b) => a.vlan - b.vlan)];
  if (!networks.some((n) => n.vlan === vlan)) networks.push({ name: "", vlan });
  return (
    <>
      <Select
        label={label}
        className="w-auto!"
        value={String(vlan)}
        disabled={busy}
        options={networks.map((n) => ({ value: String(n.vlan), label: n.vlan ? `${n.vlan} ${n.name}` : n.name }))}
        onChange={async (v) => {
          setBusy(true);
          setError("");
          try {
            await save(Number(v));
            await cache.refetchQueries({ queryKey: ["controllers"] });
          } catch (x) {
            setError((x as Error).message);
          }
          setBusy(false);
        }}
      />
      {error && <p className="mt-1 max-w-md text-xs text-bad">{error}</p>}
    </>
  );
}

/** Turns an interface of a linked device on or off, at once. */
function OnOff({ of, i, name }: { of: Status; i: Interface; name: string }) {
  const cache = useQueryClient();
  const { operate } = useRights();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const turn = async () => {
    setBusy(true);
    setError("");
    try {
      await take(client.POST("/controllers/{name}/interface", { params: { path: { name: of.name } }, body: { interface: i.id, enabled: !i.enabled } }));
      await cache.refetchQueries({ queryKey: ["controllers"] });
    } catch (x) {
      setError((x as Error).message);
    }
    setBusy(false);
  };
  const locked = i.enabled && i.locked;
  return (
    <div className="flex items-start gap-2.5">
      <span className="flex h-6 shrink-0 items-center">
        <Switch on={i.enabled} label={`${name} enabled`} title={locked || (i.enabled ? "Enabled. Click to disable" : "Disabled. Click to enable")} disabled={busy || !operate || Boolean(locked)} onClick={() => void turn()} />
      </span>
      <div className="min-w-0 pt-0.5">
        <span className={`font-medium ${i.enabled ? "" : "opacity-50"}`}>{name}</span>
        {i.switchedBy && (
          <span className="block text-xs text-soft">
            {i.waiting ? "change pending" : i.enabled ? "enabled" : "disabled"} by {i.switchedBy}
          </span>
        )}
        {error && <p className="max-w-md text-xs text-bad">{error}</p>}
      </div>
    </div>
  );
}

const portName = (p: Equipment["ports"][number]) => (p.name && p.name !== p.id ? `${p.id} · ${p.name}` : p.id);

/** What an equipment has apart from the Wi-Fi networks, which have a list of their own. */
const interfacesOf = (s: Status, e: Equipment) => s.interfaces.filter((i) => i.equipment === e.mac && !i.wifi);

const nameOfVlan = (s: Status, vlan?: number) => (vlan ? `${vlan} ${s.networks.find((n) => n.vlan === vlan)?.name ?? ""}` : "Untagged");

const interfaceKinds: Record<Interface["kind"], string> = { port: "Port", wifi: "Wi-Fi", mobile: "Mobile", vpn: "VPN", network: "Interface", other: "Other" };

function Interfaces({ status, equipment, onClose }: { status: Status; equipment: Equipment; onClose: () => void }) {
  const { operate } = useRights();
  const all = interfacesOf(status, equipment);
  const own = all.filter((i) => !i.port);
  return (
    <Dialog title={`Interfaces of ${equipment.name}`} onClose={onClose} wide>
      <Table head={["Interface", "Type", "State", "VLAN"]} empty="No interfaces reported.">
        {own.map((i) => (
          <tr key={i.id}>
            <Cell><OnOff of={status} i={i} name={i.name} /></Cell>
            <Cell>{interfaceKinds[i.kind]}</Cell>
            <Cell>{i.up === undefined ? "—" : i.up ? <Tag tone="good">link up</Tag> : <Tag>link down</Tag>}</Cell>
            <Cell>—</Cell>
          </tr>
        ))}
        {equipment.ports.map((p) => (
          <tr key={`port ${p.id}`}>
            <Cell>{((i) => (i ? <OnOff of={status} i={i} name={portName(p)} /> : portName(p)))(all.find((i) => i.port === p.id))}</Cell>
            <Cell>{interfaceKinds.port}</Cell>
            <Cell>{p.up ? <Tag tone="good">link up</Tag> : <Tag>link down</Tag>}</Cell>
            <Cell>
              {p.uplink ? (
                <span className="text-soft">to other equipment or this firewall</span>
              ) : p.vlan === undefined || !operate || status.readOnly ? (
                p.vlan === undefined ? "—" : nameOfVlan(status, p.vlan)
              ) : (
                <Vlan of={status} vlan={p.vlan} label={`VLAN of port ${p.id}`} save={(vlan) => take(client.POST("/controllers/{name}/port", { params: { path: { name: status.name } }, body: { equipment: equipment.mac, port: p.id, vlan } }))} />
              )}
            </Cell>
          </tr>
        ))}
      </Table>
    </Dialog>
  );
}

const equipmentKinds: Record<Equipment["kind"], string> = { switch: "Switch", "access-point": "Access point", gateway: "Gateway", other: "Other" };

/** Restarts a linked device, after asking. */
function Reboot({ controller, device, onClose }: { controller: string; device: Equipment; onClose: () => void }) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true);
    setError("");
    try {
      await take(client.POST("/controllers/{name}/reboot", { params: { path: { name: controller } }, body: { device: device.mac } }));
      onClose();
    } catch (x) {
      setError((x as Error).message);
    }
    setBusy(false);
  };
  return (
    <Dialog title={`Reboot ${device.name}?`} onClose={onClose}>
      {error && <Notice tone="bad">{error}</Notice>}
      <p>Everything connected to it has no network until it is back.</p>
      <div className="mt-5 flex justify-end gap-2">
        <Button onClick={onClose}>Cancel</Button>
        <Button look="danger" disabled={busy} onClick={() => void go()}>
          Reboot
        </Button>
      </div>
    </Dialog>
  );
}

/** Switches and access points, through the controllers that manage them. */
export function Switches() {
  const status = useControllers();
  const { operate } = useRights();
  const [checking, setChecking] = useState("");
  const [ports, setPorts] = useState<{ controller: string; mac: string }>();
  const [reboot, setReboot] = useState<{ controller: string; device: Equipment }>();
  const all = status.data ?? [];
  const of = (i: Item) => all.find((s) => s.name === i.name);
  const opened = all.find((s) => s.name === ports?.controller);
  const device = opened?.equipment.find((e) => e.mac === ports?.mac);
  const wifi = all.filter((s) => s.wifi.length);
  return (
    <>
      <CollectionPage
        name="controllers"
        noun="controller"
        title="Network integrations"
        about="Switches, access points and routers of other makers, such as UniFi and MikroTik."
        empty="No controller yet. Add UniFi Network, TP-Link Omada, or a device with RouterOS, OpenWrt, SONiC or SNMP, or a service such as Meraki."
        fresh={() => ({ name: "", type: "unifi", address: "" })}
        adder={(x) => <Add {...x} />}
        columns={[
          { head: "Name", cell: (i) => <span className="font-medium">{String(i.name)}</span> },
          { head: "Vendor", cell: (i) => makers[String(i.type)] },
          { head: "Address", cell: (i) => <span className="font-mono text-xs">{String(i.address)}</span> },
          {
            head: "State", live: true,
            cell: (i) => {
              const s = of(i);
              if (!s) return <span className="text-soft">after the commit</span>;
              return (
                <>
                  <Tag tone={states[s.state][0]}>{states[s.state][1]}</Tag>
                  {s.error && <p className="mt-1 max-w-md text-xs break-words text-bad">{s.error}</p>}
                </>
              );
            },
          },
          { head: "Devices", live: true, cell: (i) => of(i)?.devices ?? "—" },
          {
            head: "", live: true,
            cell: (i) =>
              operate && (
                <Button onClick={() => setChecking(String(i.name))}>
                  <ScanSearch size={16} /> Check configuration
                </Button>
              ),
          },
        ]}
        fields={fields}
      >
        {all.some((s) => s.equipment.length) && (
          <Panel title="Network devices" className="mt-4" about={{ doc: "switches#enable-and-disable-interfaces-and-reboot-devices", text: "Interfaces lists the ports and other interfaces of a device. Each can be enabled or disabled, and its access VLAN (PVID) changed, where the API of the vendor allows it. Changes apply immediately, without a commit. An interface that is the uplink to this firewall or to other equipment, or that has the management address, can't be disabled. Actions do the same for the watchdog, monitors and schedules." }}>
            <Table head={["Name", "Type", "Connected to", "Address", "Version", ""]} empty="">
              {all.flatMap((s) =>
                s.equipment.map((e) => {
                  const above = s.equipment.find((x) => x.mac === e.above);
                  return (
                    <tr key={`${s.name} ${e.mac}`}>
                      <Cell>
                        <span className="font-medium">{e.name}</span> {!e.up && <Tag tone="bad">not connected</Tag>}
                        <span className="block text-xs text-soft">{s.name}</span>
                      </Cell>
                      <Cell>{[equipmentKinds[e.kind], e.model].filter(Boolean).join(" · ")}</Cell>
                      <Cell>{above ? `${above.name}${e.abovePort ? `, port ${e.abovePort}` : ""}` : "—"}</Cell>
                      <Cell className="font-mono text-xs">{e.address ?? "—"}</Cell>
                      <Cell>{e.version ?? "—"}</Cell>
                      <Cell>
                        <div className="flex justify-end gap-2">
                          {(e.ports.length > 0 || interfacesOf(s, e).length > 0) && <Button aria-label={`Interfaces of ${e.name}`} onClick={() => setPorts({ controller: s.name, mac: e.mac })}>Interfaces</Button>}
                          {operate && e.canReboot && <Button aria-label={`Reboot ${e.name}`} onClick={() => setReboot({ controller: s.name, device: e })}>Reboot</Button>}
                        </div>
                      </Cell>
                    </tr>
                  );
                }),
              )}
            </Table>
          </Panel>
        )}
        {wifi.length > 0 && (
          <Panel title="Wi-Fi networks" className="mt-4">
            <Table head={["Name", "Controller", "Client VLAN"]} empty="">
              {wifi.map((s) => (
                <Fragment key={s.name}>
                  {s.wifi.map((w) => (
                    <tr key={w.id}>
                      <Cell>
                        {((i) => (i ? <OnOff of={s} i={i} name={w.name} /> : <span className="font-medium">{w.name}</span>))(s.interfaces.find((i) => i.wifi === w.id))}
                      </Cell>
                      <Cell>{s.name}</Cell>
                      <Cell>{w.fixed ? "—" : operate ? <Vlan of={s} vlan={w.vlan} label={`VLAN of ${w.name}`} save={(vlan) => take(client.POST("/controllers/{name}/wifi", { params: { path: { name: s.name } }, body: { wifi: w.id, vlan } }))} /> : nameOfVlan(s, w.vlan)}</Cell>
                    </tr>
                  ))}
                </Fragment>
              ))}
            </Table>
          </Panel>
        )}
      </CollectionPage>
      {checking && <Check name={checking} onClose={() => setChecking("")} />}
      {opened && device && <Interfaces status={opened} equipment={device} onClose={() => setPorts(undefined)} />}
      {reboot && <Reboot {...reboot} onClose={() => setReboot(undefined)} />}
    </>
  );
}
