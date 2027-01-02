import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { type Config, client, take, useDraft, useRights } from "../api";
import { CollectionPage } from "../collection";
import { type Field, type Item } from "../form";
import { making } from "../making";
import { live as onFirewall } from "../scope";
import type { components } from "../schema";
import { Button, Cell, Notice, Panel, Table } from "../ui";
import { texts } from "../texts/hostdevices";
import { descriptionField, nameColumn, nameField } from "./collections";

type Device = components["schemas"]["HostDeviceStatus"];

const kinds: Record<Device["kind"], string> = {
  serial: "Serial", bluetooth: "Bluetooth", gpu: "GPU", camera: "Camera", audio: "Audio", tuner: "Tuner", accelerator: "AI accelerator", printer: "Printer",
  "smart-card": "Smart card", input: "Input", storage: "Storage", network: "Network", other: "Other",
};

const usable = (d: Device) => d.forContainers || d.forVirtualMachines;

const useDevices = () => useQuery({ queryKey: ["host-devices"], queryFn: () => take(client.GET("/status/host-devices")), refetchInterval: 5000, enabled: onFirewall });

const named = (c: Config) => (c.hostDevices ?? []).map((d) => ({ value: d.name, note: d.description ?? d.device }));
const some = (v: unknown) => Array.isArray(v) && v.length > 0;
const risk = (show: boolean) =>
  show ? (
    <div className="mt-2">
      <Notice tone="warn">Direct access to hardware weakens the isolation from the firewall. Use it only with software you trust.</Notice>
    </div>
  ) : null;

/** The devices of a container. Inside a list of companions, the warning is left out. */
export const containerDevices: Field = {
  key: "hostDevices",
  label: "Host devices",
  type: "items",
  help: texts.containerDevices,
  fresh: { device: "" },
  fields: [
    { key: "device", label: "Device", type: "choice", options: making(named, "hostDevices") },
    { key: "path", label: "Additional path", placeholder: "/dev/ttyACM0", help: texts.path },
  ],
  below: (i) => risk(some(i.hostDevices)),
};

export const machineDevices: Field = {
  key: "hostDevices", label: "Host devices", type: "list", only: true, options: making(named, "hostDevices"), help: texts.machineDevices,
  below: (i) => risk(some(i.hostDevices)),
};

export function HostDevices() {
  const { data, error } = useDevices();
  const draft = useDraft();
  const { operate } = useRights();
  const [add, setAdd] = useState<Item>();
  const known = new Set((draft.data?.config.hostDevices ?? []).map((d) => d.device));
  const find = (i: Item) => data?.find((d) => d.device === i.device);
  return (
    <CollectionPage
      name="hostDevices"
      noun="host device"
      title="Device passthrough"
      about={texts.hostDevices}
      empty="No host devices yet. Add one that is connected to the firewall."
      fresh={() => ({ name: "", device: "" })}
      prefill={add}
      onPrefilled={() => setAdd(undefined)}
      columns={[
        nameColumn,
        { head: "Device", cell: (i) => <DeviceName title={find(i)?.title} id={String(i.device)} /> },
        {
          head: "State", live: true,
          cell: (i) => {
            const d = find(i);
            if (!d) return <span className="text-soft">not committed</span>;
            return d.connected && !(d.kind === "gpu" && d.message) ? <span className="text-good">Connected</span> : <span className="text-warn">{d.message ?? "Not connected"}</span>;
          },
        },
        { head: "Used by", live: true, cell: (i) => find(i)?.usedBy.join(", ") || "—" },
        { head: "Access", live: true, cell: (i) => (find(i) ? (find(i)!.shared ? "Shared by containers" : "Exclusive") : "—") },
      ]}
      fields={[
        { ...nameField, help: texts.name },
        descriptionField,
        {
          key: "device", label: "Device", type: "choice", help: texts.device,
          options: (_, item) => {
            const all = (data ?? []).filter((d) => d.connected && usable(d)).map((d) => ({ value: d.device, label: d.title, note: d.device }));
            const now = String(item.device ?? "");
            return now && !all.some((d) => d.value === now) ? [...all, { value: now, note: "not connected" }] : all;
          },
        },
      ]}
    >
      {error && <Notice tone="bad">{error.message}</Notice>}
      {onFirewall && (
        <div className="mt-6">
          <Panel title="Connected devices" about={texts.connected}>
            <Table head={["Device", "Type", "Port", "Available to", ""]} empty="No devices are connected.">
              {(data ?? []).filter((d) => d.connected).map((d) => (
                <tr key={d.port ?? d.device}>
                  <Cell><DeviceName title={d.title} id={d.device} /></Cell>
                  <Cell>{kinds[d.kind]}</Cell>
                  <Cell className="font-mono text-xs">{d.port}</Cell>
                  <Cell>
                    {d.forContainers ? (d.forVirtualMachines ? "Containers and virtual machines" : "Containers") : d.forVirtualMachines ? "Virtual machines" : "Nothing else"}
                    {d.message && <p className="text-xs text-soft">{d.message}</p>}
                  </Cell>
                  <Cell>{operate && usable(d) && !known.has(d.device) && <Button onClick={() => setAdd({ device: d.device, description: d.title })}>Add</Button>}</Cell>
                </tr>
              ))}
            </Table>
          </Panel>
        </div>
      )}
    </CollectionPage>
  );
}

function DeviceName({ title, id }: { title?: string; id: string }) {
  return (
    <>
      <span>{title ?? id}</span>
      {title && <p className="font-mono text-xs break-all text-soft">{id}</p>}
    </>
  );
}
