import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import type { components } from "../schema";
import { client, take, useDraft, useEdit, useRights } from "../api";
import { CollectionPage, Words } from "../collection";
import { type Field, Input, type Item } from "../form";
import { making } from "../making";
import { type Net, useNetworks } from "../networks";
import { formatIp, inNetwork, parseIp, parseNetwork } from "../addr";
import { Button, Cell, Dialog, Notice, PageHead, Panel, Table, Tag } from "../ui";
import { descriptionField, nameColumn, nameField, names, text } from "./collections";

type Status = components["schemas"]["SubnetStatus"];
type Allocation = components["schemas"]["Allocation"];

const kinds: Record<components["schemas"]["AddressUse"]["kind"], string> = {
  subnet: "Subnet", allocation: "Planned", gateway: "Gateway", network: "Network of an interface", interface: "Interface", dhcp: "DHCP range", reservation: "DHCP reservation",
  container: "Container", "virtual-machine": "Virtual machine", vpn: "VPN", route: "Route", device: "Device", lease: "DHCP lease", seen: "Seen on the network",
};
const uses = [
  { value: "device", label: "A device or server" },
  { value: "dhcp", label: "Range for DHCP" },
  { value: "reserved", label: "Reserved, never offered" },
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
      <PageHead title="Address plan" about="IP address management (IPAM): your networks and who has which address. Use the names for interfaces, DHCP, policies, NAT and routes. A central server shares its plan with all firewalls." />
      <div className="mb-4 space-y-2 empty:hidden">
        {plan.error && <Notice tone="bad">{plan.error.message}</Notice>}
        {plan.data?.warnings.map((w) => (
          <Notice key={w} tone="warn">
            {w}
          </Notice>
        ))}
      </div>
      {subnets.length > 0 && (
        <Panel title="Use">
          <Table head={["Subnet", "Network", "In use", "Next free", ...(several ? ["Firewalls"] : []), ""]} empty="">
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
                    <Button onClick={() => setOpen(s.name)}>Show use</Button>
                    {operate && s.available && <Button onClick={() => setTaking(s)}>Get addresses</Button>}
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
        about="A subnet can lie inside a larger one, such as the networks of a site inside the block of that site."
        empty="No subnets yet. Start with the whole block you use, such as 10.0.0.0/8."
        fresh={() => ({ name: "", prefix: "" })}
        columns={[
          nameColumn,
          { head: "Network", cell: text("prefix") },
          { head: "Gateway", cell: text("gateway", "first address") },
          { head: "Firewalls", cell: (i) => <Words of={i.firewalls} any="as the subnet around it" /> },
        ]}
        fields={[
          nameField,
          descriptionField,
          { key: "prefix", label: "Network", placeholder: "10.1.0.0/16" },
          { key: "gateway", label: "Address of the firewall", placeholder: "The first one", net: { from: (n, i) => n.prefix === i.prefix } },
          {
            key: "firewalls",
            label: "Used by these firewalls",
            type: "list",
            only: true,
            options: (c) => [...(c.central?.firewalls ?? []).map((f) => ({ value: f.name })), { value: c.system.hostname, label: `${c.system.hostname} (this one)` }],
            help: "Only they hand out its addresses. Choose several only for one network that reaches all of them. Empty means what the subnet around it says",
          },
          { key: "vrf", label: "VRF", type: "choice", none: "Main routing table", options: making((c) => (c.vrfs ?? []).map((v) => ({ value: v.name })), "vrfs") },
        ]}
      />
      <CollectionPage
        part
        minor
        name="allocations"
        noun="address"
        title="Planned addresses"
        about="Devices and servers with a fixed address, DHCP ranges and reserved parts. Devices also get a name in DNS."
        empty="No planned addresses yet."
        fresh={() => ({ name: "", subnet: "", address: "" })}
        columns={[
          nameColumn,
          { head: "Address", cell: text("address") },
          { head: "Subnet", cell: text("subnet") },
          { head: "Use", cell: (i) => uses.find((u) => u.value === (i.use ?? "device"))?.label },
          { head: "Hardware address", cell: text("mac") },
        ]}
        fields={[
          nameField,
          descriptionField,
          { key: "subnet", label: "Subnet", type: "choice", options: names("subnets") },
          { key: "use", label: "For", type: "choice", options: () => uses.slice(1), none: uses[0]!.label },
          { key: "address", label: "Address or range", net: { from: (n, i) => n.subnet !== undefined && n.subnet === i.subnet, free: true }, placeholder: "10.1.2.10 or 10.1.2.100-10.1.2.199" },
          macField,
        ]}
      />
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
        // What is planned in the larger network around it now belongs to this one.
        for (const a of c.allocations ?? []) {
          const around = c.subnets?.find((s) => s.name === a.subnet);
          const larger = around && parseNetwork(around.prefix);
          if (!larger || (around.vrf ?? "") !== (n.vrf ?? "") || larger.six !== n.range.six || larger.bits >= n.range.bits) continue;
          const whole = a.address.includes("/") ? parseNetwork(a.address) : null;
          const [from, to = from] = whole ? [whole.first, whole.last].map((x) => ({ six: whole.six, n: x })) : a.address.split("-").map((x) => parseIp(x.trim()));
          const ends = [inNetwork(n.range, from ?? null), inNetwork(n.range, to ?? null)];
          if (ends[0] && ends[1]) a.subnet = name;
          else if (ends[0] || ends[1] || (from && to && from.n < n.range.first && to.n > n.range.last)) throw new Error(`${a.name} (${a.address}) is only partly in ${n.prefix}. Change it in the plan first`);
        }
        (c.subnets ??= []).push({ name, prefix: n.prefix, ...(n.address !== first && { gateway: n.address }), ...(n.vrf && { vrf: n.vrf }) });
      }
    });
  return (
    <Panel title="Networks of your interfaces that are not in the plan" className="mt-6">
      {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
      <Table head={["Network", "Interface", "Address of the firewall", ""]} empty="">
        {left.map((n) => (
          <tr key={`${n.interface} ${n.prefix}`}>
            <Cell className="font-mono">{n.prefix}</Cell>
            <Cell className="font-mono">{n.interface}</Cell>
            <Cell className="font-mono">{n.address}</Cell>
            <Cell className="w-0">
              {operate && (
                <Button disabled={edit.isPending} aria-label={`Add ${n.prefix} to the plan`} onClick={() => add([n])}>
                  Add
                </Button>
              )}
            </Cell>
          </tr>
        ))}
      </Table>
      <div className="flex items-center justify-between gap-4 border-t border-line px-4 py-3">
        <p className="text-xs text-soft">In the plan, a network has a name for policies and everything else, and you see who uses which address. Its interface stays as it is.</p>
        {operate && left.length > 1 && (
          <Button disabled={edit.isPending} onClick={() => add(left)}>
            Add all
          </Button>
        )}
      </div>
    </Panel>
  );
}

const macField: Field = { key: "mac", label: "Hardware address", placeholder: "00:11:22:33:44:55", show: (i) => (i.use ?? "device") === "device", help: "The DHCP server then always gives the device this address" };

/** Finds free addresses in a subnet and puts them in the draft. */
function Take({ subnet, block, onClose }: { subnet: Status; /** It only holds other subnets. */ block: boolean; onClose: () => void }) {
  const draft = useDraft();
  const edit = useEdit();
  const [item, setItem] = useState<Item>({ use: block ? "network" : "device" });
  const network = item.use === "network";
  const range = item.use === "dhcp" || item.use === "reserved";
  const fields: Field[] = [
    { key: "use", label: "For", type: "choice", options: () => [...uses, { value: "network", label: "A new subnet inside it" }] },
    nameField,
    { key: "count", label: "Number of addresses", type: "number", placeholder: "1", show: () => range },
    { key: "length", label: "Size of the network", type: "number", placeholder: subnet.prefix.includes(":") ? "64" : "24", help: "Prefix length, such as 24 for 254 devices", show: () => network },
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
        className="space-y-5"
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
        <div className="flex justify-end gap-2 border-t border-line pt-5">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit" disabled={!name || taken || find.isPending || edit.isPending}>
            {found ? "Save to draft" : "Find"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
