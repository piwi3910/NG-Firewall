import { useMutation, useQuery } from "@tanstack/react-query";
import { useContext, useState } from "react";
import type { components } from "../schema";
import { client, take, useDraft, useEdit, useRights } from "../api";
import { CollectionPage, Words } from "../collection";
import { type Field, Input, type Item } from "../form";
import { Making, making } from "../making";
import { type Net, useNetworks } from "../networks";
import { formatIp } from "../addr";
import { claim, importable, importAll } from "../ipam";
import { Button, Cell, Dialog, Notice, PageHead, Panel, Table, Tag } from "../ui";
import { descriptionField, nameColumn, nameField, names, text } from "./collections";
import { texts } from "../texts/plan";

type Status = components["schemas"]["SubnetStatus"];
type Allocation = components["schemas"]["Allocation"];

const kinds: Record<components["schemas"]["AddressUse"]["kind"], string> = {
  subnet: "Subnet", allocation: "Planned", gateway: "Gateway", network: "Network of an interface", interface: "Interface", dhcp: "DHCP range", reservation: "DHCP reservation",
  container: "Container", "virtual-machine": "Virtual machine", vpn: "VPN", route: "Route", device: "Device", lease: "DHCP lease", seen: "Discovered",
};
const uses = [
  { value: "device", label: "Host" },
  { value: "dhcp", label: "DHCP pool" },
  { value: "reserved", label: "Reserved" },
];

export function AddressPlan() {
  const draft = useDraft();
  const { operate } = useRights();
  // The draft counts, so ask again when it changes.
  const plan = useQuery({ queryKey: ["address-plan", draft.data?.revision], queryFn: () => take(client.GET("/status/address-plan")), refetchInterval: 30000, placeholderData: (old) => old });
  const [open, setOpen] = useState("");
  const [taking, setTaking] = useState<Status | null>(null);
  const subnets = plan.data?.subnets ?? [];
  // Addresses of a subnet with others inside it are handed out from those.
  const blocks = new Set(subnets.filter((s, i) => (subnets[i + 1]?.depth ?? 0) > s.depth).map((s) => s.name));
  const shown = subnets.find((s) => s.name === open);
  const several = (draft.data?.config.central?.firewalls ?? []).length > 0 || subnets.some((s) => s.firewalls.length > 0);
  return (
    <>
      <PageHead title="IPAM" about={texts.ipam} />
      <div className="mb-4 space-y-2 empty:hidden">
        {plan.error && <Notice tone="bad">{plan.error.message}</Notice>}
        {plan.data?.warnings.map((w) => (
          <Notice key={w} tone="warn">
            {w}
          </Notice>
        ))}
      </div>
      {subnets.length > 0 && (
        <Panel title="Utilization">
          <Table head={["Subnet", "Prefix", "Utilization", "Next available", ...(several ? ["Firewalls"] : []), ""]} empty="">
            {subnets.map((s) => (
              <tr key={s.name}>
                <Cell>
                  <span className="block font-medium whitespace-nowrap" style={{ paddingLeft: `${s.depth * 1.25}rem` }}>
                    {s.name}
                  </span>
                </Cell>
                <Cell className="font-mono">{s.prefix}</Cell>
                <Cell>
                  <Tag tone={s.usedPercent >= 90 ? "warn" : "plain"}>{s.usedPercent > 0 && s.usedPercent < 1 ? "under 1" : Math.floor(s.usedPercent)}%</Tag>
                </Cell>
                <Cell className="font-mono">{s.nextFree ?? <span className="font-sans text-soft">{blocks.has(s.name) ? "in its subnets" : s.available ? "none" : ""}</span>}</Cell>
                {several && (
                  <Cell>
                    <Words of={s.firewalls} any="any" />
                  </Cell>
                )}
                <Cell className="w-0">
                  <div className="flex justify-end gap-2">
                    <Button onClick={() => setOpen(s.name)}>Show allocations</Button>
                    {operate && s.available && <Button onClick={() => setTaking(s)}>Allocate</Button>}
                  </div>
                </Cell>
              </tr>
            ))}
          </Table>
        </Panel>
      )}
      <Unplanned />
      <CollectionPage
        part
        minor
        name="subnets"
        noun="subnet"
        title="Subnets"
        about={texts.subnets}
        empty="No subnets yet. Start with the whole block you use, such as 10.0.0.0/8."
        fresh={() => ({ name: "", prefix: "" })}
        columns={[
          nameColumn,
          { head: "Prefix", cell: text("prefix") },
          { head: "Gateway", cell: text("gateway", "first address") },
          { head: "Firewalls", cell: (i) => <Words of={i.firewalls} any="inherited from parent" /> },
        ]}
        fields={[
          nameField,
          descriptionField,
          { key: "prefix", label: "Prefix", help: texts.prefix, placeholder: "10.1.0.0/16" },
          { key: "gateway", label: "Interface address", help: texts.gateway, placeholder: "The first one", net: { from: (n, i) => n.prefix === i.prefix } },
          {
            key: "firewalls",
            label: "Assigned firewalls",
            type: "list",
            only: true,
            options: (c) => [...(c.central?.firewalls ?? []).map((f) => ({ value: f.name })), { value: c.system.hostname, label: `${c.system.hostname} (this one)` }],
            help: texts.firewalls,
          },
          { key: "vrf", label: "VRF", help: texts.vrf, type: "choice", none: "Global (default)", options: making((c) => (c.vrfs ?? []).map((v) => ({ value: v.name })), "vrfs") },
        ]}
      />
      <CollectionPage
        part
        minor
        name="allocations"
        noun="reserved address"
        title="Reserved addresses"
        about={texts.reservedAddresses}
        empty="No reserved addresses yet."
        fresh={() => ({ name: "", subnet: "", address: "" })}
        columns={[
          nameColumn,
          { head: "Address", cell: text("address") },
          { head: "Subnet", cell: text("subnet") },
          { head: "Type", cell: (i) => uses.find((u) => u.value === (i.use ?? "device"))?.label },
          { head: "MAC address", cell: text("mac") },
        ]}
        fields={[
          nameField,
          descriptionField,
          { key: "subnet", label: "Subnet", help: texts.subnet, type: "choice", options: names("subnets") },
          { key: "use", label: "Assigned to", help: texts.use, type: "choice", options: () => uses.slice(1), none: uses[0]!.label },
          { key: "address", label: "IP address or range", help: texts.address, net: { from: (n, i) => n.subnet !== undefined && n.subnet === i.subnet, free: true }, placeholder: "10.1.2.10 or 10.1.2.100-10.1.2.199" },
          macField,
        ]}
      />
      <NotPlanned />
      {shown && (
        <Dialog title={`${shown.name}, ${shown.prefix}`} side onClose={() => setOpen("")}>
          <p className="mb-4 text-sm text-soft">
            {shown.total === undefined ? "" : `${(shown.used ?? 0).toLocaleString()} of ${shown.total.toLocaleString()} addresses are in use or planned. `}
            {!shown.available && "Another firewall or the central server hands out these addresses."}
          </p>
          <Table head={["Address", "What", "Name"]} empty="Nothing uses this subnet yet.">
            {shown.uses.map((u, i) => (
              <tr key={i}>
                <Cell className="font-mono">{u.address}</Cell>
                <Cell>
                  {kinds[u.kind]}
                  {u.firewall && <p className="text-xs text-soft">at {u.firewall}</p>}
                </Cell>
                <Cell>
                  {u.name}
                  {u.mac && <p className="font-mono text-xs text-soft">{u.mac}</p>}
                </Cell>
              </tr>
            ))}
          </Table>
        </Dialog>
      )}
      {taking && <Take subnet={taking} block={blocks.has(taking.name)} onClose={() => setTaking(null)} />}
    </>
  );
}

/** Networks of interfaces that the plan does not have. Adding them gives them a name to use everywhere. */
function Unplanned() {
  const draft = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const { networks } = useNetworks();
  const left = networks.filter((n) => n.interface && !n.subnet && !n.learned);
  if (!draft.data || !left.length) return null;
  const add = (of: Net[]) =>
    edit.mutate((c) => {
      for (const n of of) {
        const taken = new Set([...c.addresses, ...(c.subnets ?? []), ...(c.allocations ?? [])].map((x) => x.name));
        // People know a network by its zone, unless that has several.
        const zone = c.zones.find((z) => z.interfaces.includes(n.interface!));
        const base = `${zone?.interfaces.length === 1 ? zone.name : n.interface!.replace(/[^A-Za-z0-9_-]/g, "-")}${n.range.six ? "-ipv6" : ""}`;
        let name = base;
        for (let i = 2; taken.has(name); i++) name = `${base}-${i}`;
        const first = formatIp({ six: n.range.six, n: n.range.first + 1n });
        claim(c, name, n.range, n.vrf);
        (c.subnets ??= []).push({ name, prefix: n.prefix, ...(n.address !== first && { gateway: n.address }), ...(n.vrf && { vrf: n.vrf }) });
      }
    });
  return (
    <Panel
      title="Interface subnets not in IPAM"
      className="mt-4"
      actions={operate && left.length > 1 && <Button disabled={edit.isPending} onClick={() => add(left)}>Add all</Button>}
    >
      {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
      <Table head={["Prefix", "Interface", "Interface address", ""]} empty="">
        {left.map((n) => (
          <tr key={`${n.interface} ${n.prefix}`}>
            <Cell className="font-mono">{n.prefix}</Cell>
            <Cell className="font-mono">{n.interface}</Cell>
            <Cell className="font-mono">{n.address}</Cell>
            <Cell className="w-0">
              {operate && (
                <Button disabled={edit.isPending} aria-label={`Import ${n.prefix}`} onClick={() => add([n])}>
                  Add
                </Button>
              )}
            </Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

/** Address objects that stand for one address, range or network, and can have their place in IPAM too. */
function NotPlanned() {
  const draft = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const making = useContext(Making);
  const left = draft.data ? importable(draft.data.config) : [];
  if (making || !left.length) return null;
  const add = (names: string[]) => edit.mutate((c) => importAll(c, names));
  return (
    <Panel
      title="Address objects not in IPAM"
      about={texts.importObjects}
      className="mt-4"
      actions={operate && left.length > 1 && <Button disabled={edit.isPending} onClick={() => add(left.map((x) => x.name))}>Import all</Button>}
    >
      {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
      <Table head={["Name", "Address", "Import as", ""]} empty="">
        {left.map((x) => (
          <tr key={x.name}>
            <Cell className="font-medium">{x.name}</Cell>
            <Cell className="font-mono">{x.value}</Cell>
            <Cell>{x.subnet === undefined ? "Subnet" : `${x.use === "reserved" ? "Reserved range" : "Host"} in ${x.subnet}`}</Cell>
            <Cell className="w-0">
              {operate && (
                <Button disabled={edit.isPending} aria-label={`Import ${x.name}`} onClick={() => add([x.name])}>
                  Import
                </Button>
              )}
            </Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

const macField: Field = { key: "mac", label: "MAC address", placeholder: "00:11:22:33:44:55", show: (i) => (i.use ?? "device") === "device", help: texts.mac };

/** Finds free addresses in a subnet and puts them in the draft. */
function Take({ subnet, block, onClose }: { subnet: Status; /** It only holds other subnets. */ block: boolean; onClose: () => void }) {
  const draft = useDraft();
  const edit = useEdit();
  const [item, setItem] = useState<Item>({ use: block ? "network" : "device" });
  const network = item.use === "network";
  const range = item.use === "dhcp" || item.use === "reserved";
  const fields: Field[] = [
    { key: "use", label: "Assigned to", help: texts.use2, type: "choice", options: () => [...uses, { value: "network", label: "Child subnet" }] },
    nameField,
    { key: "count", label: "Number of addresses", help: texts.count, type: "number", placeholder: "1", show: () => range },
    { key: "length", label: "Prefix length", type: "number", placeholder: subnet.prefix.includes(":") ? "64" : "24", help: texts.length, show: () => network },
    macField,
  ];
  const find = useMutation({
    mutationFn: () => {
      const size = network ? { prefixLength: Number(item.length ?? (subnet.prefix.includes(":") ? 64 : 24)) } : { count: range ? Number(item.count ?? 1) : 1 };
      return take(client.POST("/tools/free-address", { body: { subnet: subnet.name, ...size } }));
    },
  });
  const found = find.data;
  const name = String(item.name ?? "").trim();
  const c = draft.data?.config;
  const taken = [...(c?.addresses ?? []), ...(c?.subnets ?? []), ...(c?.allocations ?? [])].some((x) => x.name === name);
  const save = async () => {
    if (!found) return;
    await edit.mutateAsync((c) => {
      if (network) (c.subnets ??= []).push({ name, prefix: found.address });
      else (c.allocations ??= []).push({ name, subnet: subnet.name, address: found.address, use: range ? (item.use as Allocation["use"]) : "device", ...(!range && item.mac ? { mac: String(item.mac) } : {}) });
    });
    onClose();
  };
  const error = edit.error ?? find.error;
  return (
    <Dialog title={`Get addresses from ${subnet.name}`} onClose={onClose}>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (found) save().catch(() => undefined);
          else find.mutate();
        }}
      >
        {error && <Notice tone="bad">{error.message}</Notice>}
        {c &&
          fields
            .filter((f) => f.show?.(item) ?? true)
            .map((f) => (
              <Input
                key={f.key}
                field={f}
                item={item}
                config={c}
                problems={f.key === "name" && taken ? [`${name} already exists`] : []}
                onChange={(v) => {
                  if (["use", "count", "length"].includes(f.key)) find.reset();
                  setItem({ ...item, [f.key]: v });
                }}
              />
            ))}
        {found && (
          <Notice tone="good">
            <p>
              <span className="font-mono">{found.address}</span> is free.
            </p>
          </Notice>
        )}
        {found?.warnings.map((w) => (
          <Notice key={w} tone="warn">
            {w}
          </Notice>
        ))}
        <div className="flex justify-end gap-2 border-t border-line pt-4">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit" disabled={!name || taken || find.isPending || edit.isPending}>
            {found ? "Save to draft" : "Find"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
