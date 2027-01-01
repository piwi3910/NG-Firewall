import { useQuery } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { useState } from "react";
import { client, type Config, take, useAction, useDraft, useRights } from "../api";
import { Feature, turn } from "../feature";
import { choices, type Field, Input, type Item } from "../form";
import { outsideZones } from "../objects";
import type { components } from "../schema";
import { live as onFirewall, scope } from "../scope";
import { Button, Cell, Dialog, Notice, PageHead, Panel, Table, when } from "../ui";
import { names } from "./collections";
import { Section } from "./system";

const settings: Field[] = [
  { key: "zones", label: "Zones whose devices can go into quarantine", type: "list", only: true, options: names("zones"), help: "Such as the networks of people and their devices. Leave out the zone where the internet comes in" },
  {
    key: "reasons",
    label: "What puts a device there",
    type: "list",
    only: true,
    options: () => [
      { value: "attack", label: "attack: intrusion prevention finds one in what the device sends" },
      { value: "threat", label: "threat: it tries to reach an address on a list of threat blocking" },
      { value: "decoy", label: "decoy: it connects to a decoy" },
      { value: "dns", label: "dns: it hides data in DNS or tries random names" },
      { value: "country", label: "country: it is in a country where it never was (unusual behaviour)" },
      { value: "volume", label: "volume: it sends far more than usual (unusual behaviour)" },
      { value: "scan", label: "scan: it contacts many devices or ports in a short time" },
      { value: "flood", label: "flood: it goes over the limits of a policy" },
    ],
    help: "Empty means attack. One address on a list can also be a false alarm",
  },
  { key: "severity", label: "Least severity of an attack", type: "choice", none: "major", options: choices("critical", "minor") },
  { key: "minutes", label: "Minutes after the last attack", type: "number", placeholder: "60" },
  { key: "atSwitch", label: "Also block at switches and access points", type: "check", help: "Then it reaches nobody on its own network either, nor this web interface or what it may still reach. Works with what is connected under Network integrations" },
  { key: "exceptions", label: "Never in quarantine", type: "list", only: true, options: names("addresses"), help: "Address objects, such as servers you cannot miss" },
  { key: "allow", label: "Still reachable from quarantine", type: "list", only: true, options: names("addresses"), help: "Address objects, such as an update server. A policy must allow it too" },
];

/** The zones with networks inside, which are those that go out through NAT. */
function inside(c: Config) {
  const out = outsideZones(c);
  return c.zones.map((z) => z.name).filter((z) => !out.has(z));
}

const fields: Field[] = [
  { key: "address", label: "Address of the device", net: {}, placeholder: "192.168.1.20", help: "Its IP address or hardware address" },
  { key: "minutes", label: "Minutes", type: "number", help: "Empty means the time in the settings" },
  { key: "text", label: "Why" },
];

function Add({ config, onClose }: { config: Config; onClose: () => void }) {
  const [item, setItem] = useState<Item>({});
  const add = useAction((body: components["schemas"]["QuarantineRequest"]) => take(client.POST("/status/quarantine", { body })));
  return (
    <Dialog title="Put a device in quarantine" onClose={onClose}>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate(item as components["schemas"]["QuarantineRequest"], { onSuccess: onClose });
        }}
      >
        {add.error && <Notice tone="bad">{add.error.message}</Notice>}
        <p className="text-sm text-soft">This works at once, without a commit. Its open connections end.</p>
        {fields.map((f) => (
          <Input key={f.key} field={f} item={item} config={config} onChange={(v) => setItem({ ...item, [f.key]: v })} />
        ))}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" look="main" disabled={!item.address || add.isPending}>
            Put in quarantine
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function Live({ config }: { config: Config }) {
  const s = useQuery({ queryKey: ["quarantine"], queryFn: () => take(client.GET("/status/quarantine")), refetchInterval: 5000, enabled: onFirewall });
  const release = useAction((device: string) => take(client.DELETE("/status/quarantine/{device}", { params: { path: { device } } })));
  const { operate } = useRights();
  const [adding, setAdding] = useState(false);
  const error = s.error ?? release.error;
  return (
    <>
      {error && <Notice tone="bad">{error.message}</Notice>}
      {s.data?.enabled && (
        <Panel
          title="In quarantine now"
          className="mb-6"
        >
          <Table sorts head={["Device", "Addresses", "Why", "Since", "Until", ""]} empty="No device is in quarantine.">
            {s.data.devices.map((d) => (
              <tr key={d.id}>
                <Cell>
                  {d.hostname && <p>{d.hostname}</p>}
                  <p className={`font-mono ${d.hostname ? "text-xs text-soft" : ""}`}>{d.id}</p>
                </Cell>
                <Cell className="font-mono">
                  {d.addresses.map((a) => (
                    <p key={a}>{a}</p>
                  ))}
                </Cell>
                <Cell>
                  <p className="max-w-md">{d.text}</p>
                  {d.by && <p className="text-xs text-soft">by {d.by}</p>}
                </Cell>
                <Cell sort={d.since} className="whitespace-nowrap">{when(d.since)}</Cell>
                <Cell sort={d.until} className="whitespace-nowrap">{when(d.until)}</Cell>
                <Cell className="w-0 py-1">
                  {operate && (
                    <Button aria-label={`Release ${d.hostname ?? d.id}`} disabled={release.isPending} onClick={() => release.mutate(d.id)}>
                      Release
                    </Button>
                  )}
                </Cell>
              </tr>
            ))}
          </Table>
          {operate && (
            <div className="border-t border-line px-5 py-3">
              <Button onClick={() => setAdding(true)}>
                <Plus className="size-4" /> Add device
              </Button>
            </div>
          )}
        </Panel>
      )}
      {adding && <Add config={config} onClose={() => setAdding(false)} />}
    </>
  );
}

export function Quarantine() {
  const draft = useDraft();
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const on = config.quarantine?.enabled;
  return (
    <>
      <PageHead title="Quarantine" about="Also called automated threat response: cuts a device off for a while when it attacks others, before the damage spreads." />
      <Feature
        title="Cut off devices that attack"
        part="quarantine"
        value={on ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: "Attacks from a device raise an alert, and nothing more." },
          { value: "on", label: "On", about: "The device keeps its address, but reaches nothing through the firewall, and nobody reaches it." },
        ]}
        onChange={(c, v) => {
          turn(c, "quarantine", v === "on");
          if (v === "on" && c.quarantine && !c.quarantine.zones?.length) c.quarantine.zones = inside(c);
        }}
      >
        {!config.ips?.enabled && <Notice tone="info">Intrusion prevention finds the attacks, and it is off. Until you turn it on, a device only goes into quarantine by hand or because of a list.</Notice>}
        <p className="text-sm text-soft">Devices on the same network reach each other through the switch, which the firewall does not see. Use zones of their own for devices you trust less.</p>
      </Feature>
      {scope.kind !== "shared" && <Live config={config} />}
      <Section part={{ key: "quarantine", title: "Settings", fields: settings }} config={config} />
    </>
  );
}
