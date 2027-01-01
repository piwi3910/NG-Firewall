import { useQuery } from "@tanstack/react-query";
import { Download, FileUp, KeyRound, Pencil, Plus, Trash2 } from "lucide-react";
import { type ReactNode, useContext, useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { Link, useNavigate } from "react-router";
import type { components } from "../schema";
import { type Config, type Problem, client, drop, samePath, take, useAction, useDraft, useEdit, useRights } from "../api";
import { Editor, ended, expiresField, type Field, Input, type Item, useNaming } from "../form";
import { Words } from "../collection";
import { Making } from "../making";
import { OffNote, offRow, setOff, Turn } from "../turn";
import { Button, Cell, CopyButton, Dialog, IconButton, Notice, PageHead, Panel, Switch, Table, Tag, when } from "../ui";
import { PhonePanel } from "./phones";
import { isIpv6, names } from "./collections";
import { certificates, fixedObjects, users } from "../objects";
import { propose } from "../propose";
import { type Side, isVpn, moveToZone, readWireguard, sideOf } from "../tunnels";
import { Trust } from "./certificates";
import { PeerState, peerHeads, Traffic } from "./joined";

type Schemas = components["schemas"];
type Interface = Schemas["Interface"];
type Client = Schemas["VpnClient"];
type Kind = "wireguard" | "site" | "users" | "ovpnServer" | "ovpnClient";

/** What each page can add. */
const kinds: Record<Side, Partial<Record<Kind, string>>> = {
  servers: {
    wireguard: "WireGuard: devices and other firewalls connect to this one",
    ovpnServer: "OpenVPN: people and devices connect with a file you give them",
    users: "IPsec for people, with the VPN client of their system",
    site: "IPsec: another firewall connects to this one",
  },
  clients: {
    wireguard: "WireGuard: connect to a server or another firewall",
    ovpnClient: "OpenVPN: connect to a server with the .ovpn file it gave you",
    site: "IPsec: connect to another firewall",
  },
};
const pages: Record<Side, { to: string; title: string; about: string; none: string }> = {
  servers: {
    to: "/vpn",
    title: "VPN servers",
    about: "Phones, laptops and other firewalls connect to this firewall, with WireGuard, OpenVPN or IPsec. A tunnel belongs to a zone, and only policies let its traffic through.",
    none: "No VPN servers yet.",
  },
  clients: {
    to: "/vpn-clients",
    title: "VPN clients",
    about: "This firewall connects to another firewall or to a VPN provider, with WireGuard, OpenVPN or IPsec. A tunnel belongs to a zone, and only policies let its traffic through.",
    none: "This firewall does not connect to a VPN yet.",
  },
};
const titles: Record<Kind, string> = { wireguard: "WireGuard", site: "IPsec to another firewall", users: "IPsec for people", ovpnServer: "OpenVPN", ovpnClient: "OpenVPN" };

function kindOf(i: Interface): Kind {
  if (i.type === "openvpn") return i.openvpn?.role === "client" ? "ovpnClient" : "ovpnServer";
  return i.type === "wireguard" ? "wireguard" : i.ipsec?.role === "users" ? "users" : "site";
}
/** The list of who can connect, by kind. */
const inside = (k: Kind) => (k === "wireguard" ? "peers" : "clients");
const entriesOf = (i: Interface) => (i.wireguard?.peers ?? i.ipsec?.clients ?? i.openvpn?.clients ?? []) as Item[];
const is = (...k: Kind[]) => (i: Item) => k.includes(i.kind as Kind);
/** A WireGuard tunnel with a port, which others connect to. */
const serves = (i: Item) => is("wireguard")(i) && Boolean(i.listenPort);

// These belong to the interface itself. All other fields are settings of its type.
const outer = ["name", "description", "addresses", "mtu"];

const shared = ["wireguard", "ipsec", "openvpn"];

const tunnelFields: Field[] = [
  { key: "name", label: "Name", help: "Up to 15 letters, digits and dashes, such as vpn0" },
  { key: "description", label: "Description" },
  { key: "zone", label: "Zone", options: names("zones"), help: "Choose a zone or type a new name. Policies of this zone decide what the tunnel may reach" },
  { key: "addresses", label: "Address of this firewall in the tunnel", net: { take: "new", only: "ipv4" }, type: "list", placeholder: "10.8.0.1/24", help: "Devices get an address from the same network", show: serves },
  { key: "addresses", label: "Address of this firewall in the tunnel", type: "list", placeholder: "10.8.0.2/32", help: "The other side tells which one", show: (i) => is("wireguard")(i) && !serves(i) },
  { key: "addresses", label: "Address of this firewall in the tunnel", type: "list", placeholder: "10.255.0.1/30", help: "Usually not needed", show: is("site") },
  { key: "addresses", label: "Address of this firewall in the tunnel", type: "list", placeholder: "10.9.0.1/24", help: "Optional. It can be in the network for users", show: is("users") },
  { key: "addresses", label: "Address of this firewall in the tunnel", net: { take: "new" }, type: "list", placeholder: "10.10.0.1/24", help: "Devices get an address from the same network. Add one for IPv6 if they should have that too", show: is("ovpnServer") },
  { key: "listenPort", label: "Port", type: "number", placeholder: "51820", help: "Others connect to this UDP port. Empty means this firewall only connects to others, and the tunnel is under VPN clients", show: is("wireguard") },
  { key: "publicAddress", label: "Internet name or address of this firewall", placeholder: "vpn.example.com", help: "Goes into the settings of new devices", show: serves },
  { key: "clientNetworks", label: "Networks that devices reach through the tunnel", net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "192.168.1.0/24", help: "Used for new devices. Empty sends all their traffic through the tunnel", show: serves },
  { key: "publicAddress", label: "Internet name or address of this firewall", placeholder: "vpn.example.com", help: "Goes into the files of new devices", show: is("ovpnServer") },
  {
    key: "signIn",
    label: "People sign in with",
    type: "choice",
    none: "Their file and their password",
    options: () => [{ value: "certificate", label: "Only their file" }],
    help: "With the password also comes the code of the second factor, for users who have one. Devices of nobody in particular only need their file",
    show: is("ovpnServer"),
  },
  { key: "clientNetworks", label: "Networks that devices reach through the tunnel", net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "192.168.1.0/24", help: "Empty sends all their traffic through the tunnel", show: is("ovpnServer") },
  { key: "serverName", label: "Internet name or address of this firewall", placeholder: "vpn.example.com", help: "People enter this as the server", show: is("users") },
  { key: "certificate", label: "Certificate", type: "choice", none: "One that the firewall makes", options: certificates, help: "With one from a public authority, devices need nothing installed. It must have the name above. Windows needs one with an RSA key", show: is("users") },
  { key: "addressPool", label: "Network for users", net: { take: "pool", only: "ipv4" }, placeholder: "10.9.0.0/24", help: "Each connection gets an address from it", show: is("users") },
  { key: "addressPoolIpv6", label: "IPv6 network for users", placeholder: "fd00:9::/64", help: "Each connection gets an address from it too. Empty means only IPv4", show: is("users") },
  { key: "remoteAddress", label: "Internet name or address of the other firewall", options: fixedObjects, placeholder: "branch.example.com", help: "Empty means the other firewall connects to this one, and the tunnel is under VPN servers", show: is("site") },
  { key: "remoteId", label: "Name the other firewall gives itself", help: "Optional when its address is an IP address", show: is("site") },
  { key: "localId", label: "Name this firewall gives itself", placeholder: "Its address", show: is("site") },
  { key: "presharedKey", label: "Shared secret", type: "password", help: "The same on both firewalls", show: is("site") },
  { key: "remoteNetworks", label: "Networks on the other side", type: "list", options: fixedObjects, placeholder: "10.20.0.0/16", help: "Empty means all. Then add static routes into the tunnel", show: is("site") },
  { key: "localNetworks", label: "Networks on this side", net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "192.168.1.0/24", help: "Empty means all", show: is("site") },
  { key: "localNetworks", label: "Networks that people reach through the tunnel", net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "192.168.1.0/24", help: "Empty sends all their traffic through the tunnel", show: is("users") },
  { key: "clientDns", label: "DNS servers for devices", net: {}, type: "list", options: fixedObjects, show: (i) => serves(i) || is("users")(i) },
  { key: "clientDns", label: "DNS servers for devices", net: {}, type: "list", options: fixedObjects, help: "Empty means this firewall, if its zone may use DNS here", show: is("ovpnServer"), more: true },
  { key: "servers", label: "Connect to", type: "list", placeholder: "vpn.example.com:1194", help: "With several, the next one is tried when one does not answer", show: (i) => is("ovpnClient")(i) && !i.fresh },
  { key: "username", label: "User name", help: "If the server asks for one", show: is("ovpnClient") },
  { key: "password", label: "Password", type: "password", show: is("ovpnClient") },
  { key: "remoteNetworks", label: "Networks on the other side", type: "list", options: fixedObjects, placeholder: "10.20.0.0/16", help: "The firewall makes routes to them. For internet traffic, use a policy with this tunnel as the way out", show: is("ovpnClient") },
  {
    key: "protocol",
    label: "Protocol",
    type: "choice",
    none: "UDP",
    options: () => [{ value: "tcp", label: "TCP" }],
    help: "TCP is slower, but gets through networks that only let a few ports through",
    show: (i) => is("ovpnServer")(i) || (is("ovpnClient")(i) && !i.fresh),
    more: true,
  },
  { key: "port", label: "Port", type: "number", placeholder: "1194", help: "With TCP, not 22, 53, 80 or 443, which the firewall uses itself", show: is("ovpnServer"), more: true },
  { key: "serverName", label: "Name in the certificate of the server", help: "Empty accepts each server of its authority", show: (i) => is("ovpnClient")(i) && !i.fresh, more: true },
  { key: "anyCertificate", label: "Also accept a certificate that is not marked as one of a server", type: "check", help: "Only for old servers. Another client of that VPN could pretend to be the server", show: (i) => is("ovpnClient")(i) && !i.fresh, more: true },
  {
    key: "encryption",
    label: "Encryption",
    type: "choice",
    none: "Recommended",
    options: () => [
      { value: "modern", label: "Modern only" },
      { value: "compatible", label: "Also accept older methods" },
    ],
    show: is("site", "users"),
  },
  {
    key: "postQuantum",
    label: "Protection from quantum computers",
    type: "choice",
    none: "When the other side can",
    options: () => [
      { value: "required", label: "Always, and refuse others" },
      { value: "off", label: "Off" },
    ],
    help: "Keeps traffic that somebody records today unreadable later",
    show: is("site", "users"),
  },
  { key: "mtu", label: "MTU", type: "number", placeholder: "Automatic", show: (i) => !is("ovpnClient")(i) || !i.fresh, more: true },
];

const openvpnFile: Field = { key: "file", label: "File of the server", type: "file", placeholder: "client\nremote vpn.example.com 1194\n…", help: "The .ovpn file. Programs that it wants to run never run here" };

const userField: Field = { key: "user", label: "User", type: "choice", none: "Nobody in particular", options: users, help: "Policies can name this user. A disabled user loses access" };
const offField: Field = { key: "disabled", label: "Turn off without deleting", type: "check" };

const peerFields: Field[] = [
  { key: "name", label: "Name" },
  { key: "description", label: "Description" },
  { key: "publicKey", label: "Public key of the other side" },
  { key: "networks", label: "Networks behind it", type: "list", options: fixedObjects, placeholder: "10.20.0.0/16", help: "For a single device, its address in the tunnel, such as 10.8.0.2/32" },
  { key: "endpoint", label: "Connect to", placeholder: "branch.example.com:51820", help: "Empty means the other side connects to this firewall" },
  { key: "presharedKey", label: "Shared key", type: "password", help: "Optional. The same on both sides" },
  { key: "keepaliveSeconds", label: "Keep the path open every (seconds)", type: "number", placeholder: "Off", help: "25 helps when a side is behind another router" },
  userField,
  expiresField,
  offField,
];

const clientFields: Field[] = [
  { key: "name", label: "User name in the VPN client" },
  { key: "description", label: "Description" },
  { key: "password", label: "VPN password", type: "password", help: "Empty makes a new one, but does not show it. Use Add device for that" },
  userField,
  expiresField,
  offField,
];

const openvpnFields: Field[] = [
  { key: "name", label: "Name" },
  { key: "description", label: "Description" },
  userField,
  { key: "addresses", label: "Address in the tunnel", type: "list", placeholder: "10.10.0.2", help: "From the network of the tunnel. It stays the same each time" },
  { key: "networks", label: "Networks behind it", type: "list", options: fixedObjects, placeholder: "10.20.0.0/16", help: "For another firewall or router. The firewall makes routes to them" },
  expiresField,
  offField,
];

function toForm(i: Interface, c: Config): Item {
  const settings = { ...(i.wireguard ?? i.ipsec ?? i.openvpn) } as Item;
  for (const k of ["role", "peers", "clients"]) delete settings[k];
  const own = Object.fromEntries(outer.map((k) => [k, i[k as keyof Interface]]).filter(([, v]) => v !== undefined));
  return { ...settings, ...own, kind: kindOf(i), zone: c.zones.find((z) => z.interfaces.includes(i.name))?.name ?? "" };
}

/** Writes the form back, and puts the tunnel in its zone. */
function store(c: Config, item: Item, before?: string) {
  const { kind, zone, file: _, fresh: __, ...rest } = item;
  const old = c.interfaces.find((i) => i.name === before);
  if (before && !old) throw new Error("This tunnel does not exist any more. Close this and add it again if you still need it.");
  const settings = Object.fromEntries(Object.entries(rest).filter(([k]) => !outer.includes(k)));
  const own = Object.fromEntries(Object.entries(rest).filter(([k]) => outer.includes(k)));
  const addresses = (own.addresses as string[] | undefined)?.length ? own.addresses : undefined;
  // What this form does not show stays as it is.
  const hidden = (k: string) => tunnelFields.some((f) => f.key === k) && !tunnelFields.some((f) => f.key === k && (f.show?.(item) ?? true));
  const others = Object.fromEntries(Object.entries(old ?? {}).filter(([k]) => (!outer.includes(k) || hidden(k)) && !["type", "mode", ...shared].includes(k)));
  // Interfaces can set IPv6 apart. The mode is then about IPv4 alone, so only a change of the addresses changes it.
  const list = addresses as string[] | undefined;
  const unchanged = hidden("addresses") || JSON.stringify(old?.addresses ?? []) === JSON.stringify(list ?? []);
  const four = old?.ipv6Mode ? list?.some((a) => !isIpv6(a, c)) : list;
  const mode = old && unchanged ? old.mode : four ? "static" : "none";
  const next = { ...others, ...own, ...(hidden("addresses") ? {} : { addresses }), mode, type: kind === "wireguard" ? kind : String(kind).startsWith("ovpn") ? "openvpn" : "ipsec" } as Interface;
  if (kind === "wireguard") next.wireguard = { ...settings, peers: old?.wireguard?.peers };
  else if (kind === "ovpnServer") next.openvpn = { ...settings, clients: old?.openvpn?.clients };
  else if (kind === "ovpnClient") next.openvpn = { ...Object.fromEntries(Object.entries(old?.openvpn ?? {}).filter(([k]) => hidden(k))), ...settings, role: "client" };
  else next.ipsec = { ...settings, role: kind as "site" | "users", clients: kind === "users" ? old?.ipsec?.clients : undefined };
  if (old) c.interfaces[c.interfaces.indexOf(old)] = next;
  else c.interfaces.push(next);
  moveToZone(c, next.name, zone, before);
}

/** Adds the tunnel that the file of a VPN provider or another firewall describes. */
function bring(c: Config, item: Item) {
  const file = readWireguard(String(item.file ?? ""));
  const taken: string[] = [];
  const peers = file.peers.map((p) => {
    const name = propose("vpnPeers", p, c, taken) || `server${taken.length || ""}`;
    taken.push(name);
    return { ...p, name };
  });
  const name = String(item.name);
  c.interfaces.push({ name, type: "wireguard", mode: "static", addresses: file.addresses, mtu: file.mtu, wireguard: { privateKey: file.privateKey, peers } } as Interface);
  moveToZone(c, name, item.zone);
}

const isOpenvpn = (i: Item) => /^\s*(remote|client|<ca>)(\s|$)/m.test(String(i.file ?? ""));
const fileFields: Field[] = [
  { key: "file", label: "File", type: "file", placeholder: "[Interface]\nPrivateKey = …", help: "The .conf file of WireGuard or the .ovpn file of OpenVPN that the other side made for this firewall. DNS servers in it are not used" },
  { key: "username", label: "User name", help: "If the server asks for one", show: isOpenvpn },
  { key: "password", label: "Password", type: "password", show: isOpenvpn },
  { key: "name", label: "Name", help: "Up to 15 letters, digits and dashes, such as vpn0" },
  { key: "zone", label: "Zone", options: names("zones"), help: "Choose a zone or type a new name. Policies decide what goes to it. A provider belongs in a zone of its own" },
];

const Fact = ({ label, children }: { label: string; children: ReactNode }) => (
  <div>
    <dt className="text-sm text-soft">{label}</dt>
    <dd className="font-mono break-all">{children}</dd>
  </div>
);

/** Asks for a name, then shows what the device needs. */
function AddDevice({ tunnel, config, onClose }: { tunnel: Interface; config: Config; onClose: () => void }) {
  const [item, setItem] = useState<Item>({ name: "" });
  const [made, setMade] = useState<Client>();
  const naming = useNaming({ of: "vpnPeers", config, taken: entriesOf(tunnel).map((p) => String(p.name)) });
  const openvpn = tunnel.type === "openvpn";
  const add = useAction((i: Item) => take(client.POST("/vpn/{interface}/clients", { params: { path: { interface: tunnel.name } }, body: { name: naming.name(i), user: (i.user as string) || undefined } })));
  if (made) {
    const file = made.config && URL.createObjectURL(new Blob([made.config], { type: "text/plain" }));
    return (
      <Dialog title={`Settings for ${made.name}`} onClose={onClose}>
        <div className="space-y-5">
          <Notice tone="warn">This is shown only once. Commit the draft to let the device connect.</Notice>
          {made.config ? (
            <>
              <p>{openvpn ? "Import this in the OpenVPN app of the device. If it gets lost, delete the device and add it again." : "Import this in the WireGuard app of the device."}</p>
              <pre data-private className="max-h-80 overflow-auto rounded-sm bg-hover p-4 font-mono text-sm">{made.config}</pre>
              <div className="flex flex-wrap justify-end gap-2">
                <CopyButton text={made.config} />
                <a className="az-btn az-btn--primary" href={file} download={openvpn ? `${made.name}.ovpn` : `${made.name.slice(0, 15)}.conf`}>
                  <Download size={16} /> Download
                </a>
              </div>
            </>
          ) : (
            <>
              <p>Add an IKEv2 connection on the device, and make it trust the certificate of this firewall first.</p>
              <dl className="space-y-3">
                <Fact label="Server and remote ID">{made.server}</Fact>
                <Fact label="User name">{made.username}</Fact>
                <Fact label="Password">
                  <span data-private>{made.password}</span>
                </Fact>
              </dl>
              <div className="flex flex-wrap justify-end gap-2">
                <CopyButton text={made.password ?? ""} />
                <Trust config={config} certificate={tunnel.ipsec?.certificate} brief />
              </div>
            </>
          )}
        </div>
      </Dialog>
    );
  }
  return (
    <Dialog title={`Add device to ${tunnel.name}`} onClose={onClose}>
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate(item, { onSuccess: setMade });
        }}
      >
        {add.error && <Notice tone="bad">{[add.error.message, ...((add.error as { problems?: Problem[] }).problems ?? []).map((p) => p.message)].join(". ")}</Notice>}
        {naming.wrap({ key: "name", label: "Name", placeholder: "anna-phone", help: "Letters, digits, dashes and underscores" }, item, (f, shown) => (
          <Input field={f} item={shown} config={config} onChange={(v) => setItem({ ...item, name: v })} />
        ))}
        <Input field={userField} item={item} config={config} onChange={(v) => setItem({ ...item, user: v })} />
        <div className="flex justify-end gap-2 border-t border-line pt-5">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit" disabled={add.isPending || !naming.name(item)}>
            Add device
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

type Open = { what: "tunnel"; tunnel?: Interface } | { what: "peer"; tunnel: Interface; peer?: Item } | { what: "device"; tunnel: Interface } | { what: "file" };
/** What the firewall did not take from a file. */
type Notes = { name: string; notes: string[]; login: boolean };

/** The VPNs that others connect to, or those where this firewall connects to others. */
export function Vpn({ side }: { side: Side }) {
  const go = useNavigate();
  const draft = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const live = useQuery({ queryKey: ["vpn"], queryFn: () => take(client.GET("/status/vpn")), refetchInterval: 5000 });
  // Another dialog asks for the one of a tunnel, or of a device or firewall in it.
  const asked = useContext(Making);
  const [notes, setNotes] = useState<Notes>();
  const importing = useAction((a: { name: string; body: Schemas["VpnFile"] }) => take(client.POST("/vpn/{interface}/file", { params: { path: { interface: a.name } }, body: a.body })));
  const [open, setOpen] = useState<Open | null>(() => {
    const [name, type, , peer] = asked?.at ?? [];
    const tunnel = draft.data?.config.interfaces.find((i) => i.name === name && isVpn(i));
    if (!tunnel) return null;
    const found = entriesOf(tunnel).find((p) => p.name === peer);
    if (peer && shared.includes(type ?? "") && !found) return null;
    return found ? { what: "peer", tunnel, peer: found } : { what: "tunnel", tunnel };
  });
  const gone = !!asked && !!draft.data && !open;
  useEffect(() => {
    if (gone) asked?.onDone();
  }, [gone]);
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config, problems, changes } = draft.data;
  const tunnels = config.interfaces.filter((i) => sideOf(i) === side);
  const there: Side = side === "servers" ? "clients" : "servers";
  const elsewhere = config.interfaces.filter((i) => sideOf(i) === there);
  const page = pages[side];
  const kind: Field = { key: "kind", label: "Type", type: "choice", options: () => Object.entries(kinds[side]).map(([value, label]) => ({ value, label })) };
  const close = () => (asked ? asked.onDone() : setOpen(null));
  const list = (c: Config, t: Interface) => {
    const i = c.interfaces.find((x) => x.name === t.name);
    if (i?.wireguard) return (i.wireguard.peers ??= []) as Item[];
    if (i?.ipsec) return (i.ipsec.clients ??= []) as Item[];
    if (i?.openvpn) return (i.openvpn.clients ??= []) as Item[];
    throw new Error("Someone else removed this tunnel");
  };
  const remove = (t: Interface) =>
    edit.mutateAsync((c) => {
      c.interfaces = c.interfaces.filter((i) => i.name !== t.name);
      for (const z of c.zones) z.interfaces = z.interfaces.filter((n) => n !== t.name);
    });
  /** Sends the file of an OpenVPN server to the firewall, which reads it. Then shows what it left out. */
  const readOpenvpn = async (name: string, item: Item) => {
    const text = (k: string) => (item[k] ? String(item[k]) : undefined);
    const got = await importing.mutateAsync({ name, body: { file: text("file") ?? "", zone: text("zone"), username: text("username"), password: text("password") } });
    if (got.notes.length || got.needsPassword) setNotes({ name, notes: got.notes, login: got.needsPassword });
  };
  const dialogs = (
    <>
      {open?.what === "tunnel" && (
        <Editor
          title={open.tunnel ? `Edit tunnel ${open.tunnel.name}` : "Add tunnel"}
          fields={open.tunnel ? [...tunnelFields, { ...openvpnFile, label: "New file of the server", help: "Only when the server gave you another one. It replaces the keys and servers", show: is("ovpnClient"), more: true }] : [kind, { ...openvpnFile, show: is("ovpnClient") }, ...tunnelFields]}
          initial={open.tunnel ? toForm(open.tunnel, config) : { name: "", kind: "wireguard", zone: "vpn", fresh: true, ...(side === "servers" ? { listenPort: 51820 } : {}) }}
          config={config}
          // The form is flat, so leave out the part of the path that names the type.
          problems={problems.filter((p) => p.path[0] === "interfaces").map((p) => ({ ...p, path: p.path.filter((w, n) => n !== 2 || !shared.includes(w)) }))}
          path={open.tunnel ? ["interfaces", open.tunnel.name] : []}
          keyField="name"
          of="interfaces"
          taken={config.interfaces.filter((i) => i.name !== open.tunnel?.name).map((i) => i.name)}
          onClose={close}
          onDelete={asked && open.tunnel ? () => remove(open.tunnel!).then(close) : undefined}
          onSave={async (item) => {
            let now: Side | undefined;
            const name = String(item.name);
            if (!open.tunnel && item.kind === "ovpnClient") {
              if (!item.file) throw new Error("Choose the .ovpn file that the server gave you");
              await readOpenvpn(name, item);
              return edit.mutateAsync((c) => {
                const i = c.interfaces.find((x) => x.name === name);
                if (i) Object.assign(i, { description: item.description, openvpn: { ...i.openvpn, remoteNetworks: item.remoteNetworks } });
              });
            }
            await edit.mutateAsync((c) => {
              store(c, item, open.tunnel?.name);
              now = sideOf(c.interfaces.find((i) => i.name === item.name)!);
            });
            if (item.file) await readOpenvpn(name, item);
            // Who starts the connection can have changed, and with it the page.
            if (!asked && now && now !== side) void go(pages[now].to);
          }}
        />
      )}
      {open?.what === "file" && (
        <Editor
          title="Import file"
          fields={fileFields}
          initial={{ name: "", kind: "wireguard", zone: "provider" }}
          config={config}
          keyField="name"
          of="interfaces"
          taken={config.interfaces.map((i) => i.name)}
          onClose={close}
          onSave={(item) => (isOpenvpn(item) ? readOpenvpn(String(item.name), item) : edit.mutateAsync((c) => bring(c, item)))}
        />
      )}
      {notes && (
        <Dialog title={`What the firewall read for ${notes.name}`} onClose={() => setNotes(undefined)}>
          <div className="space-y-4">
            {notes.login && <Notice tone="warn">The server asks for a user name and a password. Edit the tunnel to enter them.</Notice>}
            {notes.notes.length > 0 && (
              <ul className="list-disc space-y-2 pl-5">
                {notes.notes.map((n) => (
                  <li key={n}>{n}.</li>
                ))}
              </ul>
            )}
            <div className="flex justify-end">
              <Button look="main" onClick={() => setNotes(undefined)}>
                Close
              </Button>
            </div>
          </div>
        </Dialog>
      )}
      {open?.what === "peer" && (
        <Editor
          title={open.peer ? `Edit ${String(open.peer.name)}` : `Add ${side === "clients" ? "server" : "firewall"} to ${open.tunnel.name}`}
          fields={{ wireguard: peerFields, openvpn: openvpnFields }[open.tunnel.type as string] ?? clientFields}
          initial={open.peer ?? { name: "", publicKey: "" }}
          config={config}
          problems={problems}
          path={open.peer ? ["interfaces", open.tunnel.name, open.tunnel.type!, inside(kindOf(open.tunnel)), String(open.peer.name)] : []}
          keyField="name"
          of="vpnPeers"
          taken={entriesOf(open.tunnel).filter((p) => p.name !== open.peer?.name).map((p) => String(p.name))}
          onClose={close}
          onDelete={
            asked
              ? () =>
                  edit.mutateAsync((c) => drop(list(c, open.tunnel), (x) => x.name === open.peer?.name)).then(close)
              : undefined
          }
          onSave={(item) =>
            edit.mutateAsync((c) => {
              const l = list(c, open.tunnel);
              const at = open.peer ? l.findIndex((x) => x.name === open.peer?.name) : -1;
              if (open.peer && at < 0) throw new Error("This entry does not exist any more. Close this and add it again if you still need it.");
              if (at < 0) l.push(item);
              else l[at] = item;
            })
          }
        />
      )}
    </>
  );
  if (asked) return createPortal(dialogs, document.body);
  return (
    <>
      <PageHead title={page.title} about={page.about}>
        {operate && side === "clients" && (
          <Button onClick={() => setOpen({ what: "file" })}>
            <FileUp size={16} /> Import file
          </Button>
        )}
        {operate && (
          <Button look="main" onClick={() => setOpen({ what: "tunnel" })}>
            <Plus size={16} /> Add tunnel
          </Button>
        )}
      </PageHead>
      {edit.error && (
        <div className="mb-4">
          <Notice tone="bad">{edit.error.message}</Notice>
        </div>
      )}
      {side === "servers" && <PhonePanel />}
      {tunnels.length === 0 && (
        <Panel className="mt-6">
          <p className="px-5 py-12 text-center text-sm text-soft">{page.none}</p>
        </Panel>
      )}
      <div className="mt-6 space-y-6">
        {tunnels.map((t) => {
          const kind = kindOf(t);
          const now = live.data?.find((s) => s.interface === t.name);
          const zone = config.zones.find((z) => z.interfaces.includes(t.name))?.name;
          const path = ["interfaces", t.name];
          const settings = t.type;
          const row = operate && ["wireguard", "users", "ovpnServer"].includes(kind);
          const inner = inside(kind);
          const other: Item = kind === "ovpnClient" ? { name: t.openvpn?.servers?.[0] || "Server", networks: t.openvpn?.remoteNetworks } : { name: t.ipsec?.remoteId || t.ipsec?.remoteAddress || "Other firewall", networks: t.ipsec?.remoteNetworks };
          const single = kind === "site" || kind === "ovpnClient";
          const entries = single ? [other] : entriesOf(t);
          const own = problems.filter((p) => samePath(p.path, path) && p.path[3] !== inner);
          return (
            <Panel key={t.name}>
              <div className="flex flex-wrap items-center justify-between gap-4 border-b border-line px-5 py-4">
                <div className="min-w-0">
                  <h2 className="flex flex-wrap items-center gap-2 font-semibold">
                    <Switch on={!t.disabled} label={`${t.name} is used`} title={t.disabled ? "Turned off. Click to use it" : "In use. Click to turn it off"} disabled={!operate || edit.isPending} onClick={() => edit.mutate((c) => c.interfaces.filter((x) => x.name === t.name).forEach((x) => setOff(x, !t.disabled)))} />
                    {t.name} <Tag>{titles[kind]}</Tag>
                    {changes.some((c) => samePath(c.path, path)) && <Tag tone="warn">edited</Tag>}
                  </h2>
                  <p className="mt-1 text-sm text-soft">
                    {t.description ? `${t.description}. ` : ""}
                    {zone ? `Zone ${zone}` : "In no zone, so nothing passes"} <OffNote off={!!t.disabled} path={path} className="ml-2" />
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {kind === "users" && <Trust config={config} certificate={t.ipsec?.certificate} brief />}
                  {operate && kind === "wireguard" && (
                    <Button onClick={() => setOpen({ what: "peer", tunnel: t })}>
                      <Plus size={16} /> Add {side === "clients" ? "server" : "firewall"}
                    </Button>
                  )}
                  {row && side === "servers" && (
                    <Button onClick={() => setOpen({ what: "device", tunnel: t })}>
                      <Plus size={16} /> Add device
                    </Button>
                  )}
                  {operate && (
                    <>
                      <IconButton label={`Edit ${t.name}`} onClick={() => setOpen({ what: "tunnel", tunnel: t })}>
                        <Pencil size={16} />
                      </IconButton>
                      <IconButton label={`Delete ${t.name}`} disabled={edit.isPending} onClick={() => void remove(t).catch(() => {})}>
                        <Trash2 size={16} />
                      </IconButton>
                    </>
                  )}
                </div>
              </div>
              <div className="space-y-3 px-5 py-4 empty:hidden">
                {own.map((p) => (
                  <Notice key={p.path.join() + p.message} tone="bad">
                    {p.message}
                  </Notice>
                ))}
                {now?.error && <Notice tone="warn">{now.error}</Notice>}
                {kind === "ovpnClient" && now?.addresses && (
                  <p className="text-sm text-soft">
                    Address of this firewall <Words of={now.addresses} any="—" />
                  </p>
                )}
                {now?.offered && (
                  <p className="text-sm text-soft">
                    The server offers the way to <Words of={now.offered} any="—" />. Only the networks you enter are used.
                  </p>
                )}
                {now?.publicKey && (
                  <p className="flex flex-wrap items-center gap-2 text-sm text-soft">
                    <KeyRound size={14} aria-hidden /> Public key of this firewall <span className="font-mono break-all text-ink">{now.publicKey}</span>
                  </p>
                )}
              </div>
              <Table head={["Name", "State", "User", ...peerHeads(side === "clients" ? "Connects to" : "Connects from"), ...(row ? [""] : [])]} empty={side === "clients" ? "No server to connect to yet." : "Nobody can connect yet."}>
                {entries.map((e, n) => {
                  const name = String(e.name);
                  const s = single ? now?.peers[0] : now?.peers.find((p) => p.name === name);
                  const about = (
                    <>
                      <span className="font-medium">{name}</span>
                      {e.expires && !ended(e.expires) ? <p className="text-xs text-soft">until {when(String(e.expires))}</p> : null}
                      {e.description ? <p className="text-xs text-soft">{String(e.description)}</p> : null}
                    </>
                  );
                  return (
                    <tr key={`${name}-${n}`} className={offRow(e.disabled)}>
                      <Cell>
                        {row ? (
                          <Turn
                            name={name}
                            off={!!e.disabled}
                            path={[...path, settings, inner, name]}
                            disabled={edit.isPending}
                            onTurn={(off) => edit.mutate((c) => list(c, t).filter((x) => x.name === name).forEach((x) => setOff(x, off)))}
                          >
                            {about}
                          </Turn>
                        ) : (
                          about
                        )}
                        {!single &&
                          problems
                            .filter((p) => samePath(p.path, [...path, settings, inner, name]))
                            .map((p) => (
                              <p key={p.message} className="mt-1 max-w-sm text-xs text-bad">
                                {p.message}
                              </p>
                            ))}
                      </Cell>
                      <Cell>{e.disabled ? <Tag>off</Tag> : ended(e.expires) ? <Tag tone="warn">expired</Tag> : <PeerState of={s} />}
                      </Cell>
                      <Cell>{String(e.user ?? "") || "—"}</Cell>
                      <Traffic of={s} networks={e.networks} />
                      {row && (
                        <Cell className="w-0 py-1">
                          <div className="flex justify-end">
                            <IconButton label={`Edit ${name}`} onClick={() => setOpen({ what: "peer", tunnel: t, peer: e })}>
                              <Pencil size={16} />
                            </IconButton>
                            <IconButton
                              label={`Delete ${name}`}
                              disabled={edit.isPending}
                              onClick={() =>
                                edit.mutate((c) => {
                                  const l = list(c, t);
                                  const at = l.findIndex((x) => x.name === name);
                                  if (at >= 0) l.splice(at, 1);
                                })
                              }
                            >
                              <Trash2 size={16} />
                            </IconButton>
                          </div>
                        </Cell>
                      )}
                    </tr>
                  );
                })}
              </Table>
            </Panel>
          );
        })}
      </div>
      <p className="mt-6 text-sm text-soft">
        {elsewhere.length > 0 && (
          <>
            {elsewhere.map((i) => i.name).join(", ")}: see <Link className="text-link" to={pages[there].to}>{pages[there].title}</Link>.{" "}
          </>
        )}
        Tailscale and Cloudflare tunnels are under <Link className="text-link" to="/interfaces">Interfaces</Link>.
      </p>
      {open?.what === "device" && <AddDevice tunnel={open.tunnel} config={config} onClose={close} />}
      {dialogs}
    </>
  );
}
