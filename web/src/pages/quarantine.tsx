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
import { addressObjects, names } from "./collections";
import { Section } from "./system";
import { texts } from "../texts/quarantine";

const settings: Field[] = [
  { key: "zones", label: "Monitored zones", type: "list", only: true, options: names("zones"), help: texts.zones },
  {
    key: "reasons",
    label: "Triggers",
    type: "list",
    only: true,
    options: () => [
      { value: "attack", label: "attack: outbound IPS event" },
      { value: "threat", label: "threat: connection to a threat feed address" },
      { value: "decoy", label: "decoy: connection to a honeypot" },
      { value: "dns", label: "dns: DNS tunneling or DGA" },
      { value: "country", label: "country: connection to a new country" },
      { value: "volume", label: "volume: anomalous upload volume" },
      { value: "scan", label: "scan: host sweep or port scan" },
      { value: "flood", label: "flood: DoS protection limit exceeded" },
    ],
    help: texts.reasons,
  },
  { key: "severity", label: "Minimum IPS severity", help: texts.severity, type: "choice", none: "major", options: choices("critical", "minor") },
  { key: "minutes", label: "Quarantine duration (minutes)", help: texts.minutes, type: "number", placeholder: "60" },
  { key: "atSwitch", label: "Enforce on switches and access points", type: "check", help: texts.atSwitch },
  { key: "exceptions", label: "Exempt devices", type: "list", only: true, options: addressObjects, help: texts.exceptions },
  { key: "allow", label: "Allowed destinations", type: "list", only: true, options: addressObjects, help: texts.allow },
];

/** The zones with networks inside, which are those that go out through NAT. */
function inside(c: Config) {
  const out = outsideZones(c);
  return c.zones.map((z) => z.name).filter((z) => !out.has(z));
}

const fields: Field[] = [
  { key: "address", label: "Device address", net: {}, placeholder: "192.168.1.20", help: texts.address },
  { key: "minutes", label: "Duration (minutes)", type: "number", help: texts.minutes2 },
  { key: "text", label: "Reason", help: texts.text },
];

function Add({ config, onClose }: { config: Config; onClose: () => void }) {
  const [item, setItem] = useState<Item>({});
  const add = useAction((body: components["schemas"]["QuarantineRequest"]) => take(client.POST("/status/quarantine", { body })));
  return (
    <Dialog title="Quarantine a device" onClose={onClose}>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate(item as components["schemas"]["QuarantineRequest"], { onSuccess: onClose });
        }}
      >
        {add.error && <Notice tone="bad">{add.error.message}</Notice>}
        {fields.map((f) => (
          <Input key={f.key} field={f} item={item} config={config} onChange={(v) => setItem({ ...item, [f.key]: v })} />
        ))}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" look="main" disabled={!item.address || add.isPending}>
            Quarantine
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
          title="Quarantined devices"
          className="mb-4"
        >
          <Table sorts head={["Device", "Addresses", "Reason", "Since", "Expires", ""]} empty="No device is in quarantine.">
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
            <div className="border-t border-line px-4 py-3">
              <Button onClick={() => setAdding(true)}>
                <Plus className="size-4" /> Quarantine device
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
      <PageHead title="Quarantine" about={texts.quarantine} />
      <Feature
        title="Automatic quarantine"
        part="quarantine"
        value={on ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: texts.off },
          { value: "on", label: "On", about: texts.on },
        ]}
        onChange={(c, v) => {
          turn(c, "quarantine", v === "on");
          if (v === "on" && c.quarantine && !c.quarantine.zones?.length) c.quarantine.zones = inside(c);
        }}
      >
        {!config.ips?.enabled && <Notice tone="info">Intrusion prevention is off, so a device only goes into quarantine by hand or because of a list.</Notice>}
      </Feature>
      {scope.kind !== "shared" && <Live config={config} />}
      <Section part={{ key: "quarantine", title: "Settings", fields: settings }} config={config} />
    </>
  );
}
