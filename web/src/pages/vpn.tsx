import { useQuery } from "@tanstack/react-query";
import { Download, FileUp, KeyRound, Pencil, Plus, Trash2 } from "lucide-react";
import { type ReactNode, useContext, useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { Link, useNavigate } from "react-router";
import type { components } from "../schema";
import { type Config, type Problem, client, drop, samePath, take, useAction, useDraft, useEdit, useRights } from "../api";
import { choices, Editor, ended, expiresField, type Field, Input, type Item, useNaming } from "../form";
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
import type { About } from "../help";
import { texts } from "../texts/vpn";

type Schemas = components["schemas"];
type Interface = Schemas["Interface"];
type Client = Schemas["VpnClient"];
type Kind = "wireguard" | "site" | "users" | "ovpnServer" | "ovpnClient";

/** What each page can add. */
const kinds: Record<Side, Partial<Record<Kind, string>>> = {
  servers: {
    wireguard: "WireGuard server",
    ovpnServer: "OpenVPN server",
    users: "IPsec remote access (IKEv2)",
    site: "IPsec site-to-site (responder)",
  },
  clients: {
    wireguard: "WireGuard client",
    ovpnClient: "OpenVPN client (.ovpn)",
    site: "IPsec site-to-site (initiator)",
  },
};
const pages: Record<Side, { to: string; title: string; about: About; none: string }> = {
  servers: {
    to: "/vpn",
    title: "VPN servers",
    about: texts.vpnServers,
    none: "No VPN servers yet.",
  },
  clients: {
    to: "/vpn-clients",
    title: "VPN clients",
    about: texts.vpnClients,
    none: "This firewall does not connect to a VPN yet.",
  },
};
const titles: Record<Kind, string> = { wireguard: "WireGuard", site: "IPsec site-to-site", users: "IPsec remote access", ovpnServer: "OpenVPN", ovpnClient: "OpenVPN" };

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

/** An OpenVPN client whose file was read. A new one gets all this from its file. */
const connects = (i: Item) => is("ovpnClient")(i) && !i.fresh;
const protects = (i: Item) => connects(i) && Boolean(i.keyProtection) && i.keyProtection !== "off";

const tunnelFields: Field[] = [
  { key: "name", label: "Name", help: texts.name },
  { key: "description", label: "Description" },
  { key: "zone", label: "Zone", options: names("zones"), help: texts.zone },
  { key: "addresses", label: "Tunnel interface address", net: { take: "new", only: "ipv4" }, type: "list", placeholder: "10.8.0.1/24", help: texts.addresses, show: serves },
  { key: "addresses", label: "Tunnel interface address", type: "list", placeholder: "10.8.0.2/32", help: texts.addresses2, show: (i) => is("wireguard")(i) && !serves(i) },
  { key: "addresses", label: "Tunnel interface address", type: "list", placeholder: "10.255.0.1/30", help: texts.addresses3, show: is("site") },
  { key: "addresses", label: "Tunnel interface address", type: "list", placeholder: "10.9.0.1/24", help: texts.addresses4, show: is("users") },
  { key: "addresses", label: "Tunnel interface address", net: { take: "new" }, type: "list", placeholder: "10.10.0.1/24", help: texts.addresses5, show: is("ovpnServer") },
  { key: "listenPort", label: "Listen port", type: "number", placeholder: "51820", help: texts.listenPort, show: is("wireguard") },
  { key: "publicAddress", label: "Public endpoint (hostname or IP)", placeholder: "vpn.example.com", help: texts.publicAddress, show: serves },
  { key: "clientNetworks", label: "Client routes (split tunneling)", net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "192.168.1.0/24", help: texts.clientNetworks, show: serves },
  { key: "publicAddress", label: "Public endpoint (hostname or IP)", placeholder: "vpn.example.com", help: texts.publicAddress2, show: is("ovpnServer") },
  {
    key: "signIn",
    label: "Client authentication",
    type: "choice",
    none: "Certificate and password",
    options: () => [{ value: "certificate", label: "Certificate only" }],
    help: texts.signIn,
    show: is("ovpnServer"),
  },
  { key: "clientNetworks", label: "Client routes (split tunneling)", net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "192.168.1.0/24", help: texts.clientNetworks2, show: is("ovpnServer") },
  { key: "serverName", label: "Public endpoint (hostname or IP)", placeholder: "vpn.example.com", help: texts.serverName, show: is("users") },
  { key: "certificate", label: "Certificate", type: "choice", none: "Generated by the firewall", options: certificates, help: texts.certificate, show: is("users") },
  { key: "addressPool", label: "Client address pool (IPv4)", net: { take: "pool", only: "ipv4" }, placeholder: "10.9.0.0/24", help: texts.addressPool, show: is("users") },
  { key: "addressPoolIpv6", label: "Client address pool (IPv6)", placeholder: "fd00:9::/64", help: texts.addressPoolIpv6, show: is("users") },
  { key: "remoteAddress", label: "Remote gateway", options: fixedObjects, placeholder: "branch.example.com", help: texts.remoteAddress, show: is("site") },
  { key: "remoteId", label: "Remote ID", help: texts.remoteId, show: is("site") },
  { key: "localId", label: "Local ID", help: texts.localId, placeholder: "Its address", show: is("site") },
  { key: "presharedKey", label: "Pre-shared key (PSK)", type: "password", help: texts.presharedKey, show: is("site") },
  { key: "remoteNetworks", label: "Remote subnets", type: "list", options: fixedObjects, placeholder: "10.20.0.0/16", help: texts.remoteNetworks, show: is("site") },
  { key: "localNetworks", label: "Local subnets", net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "192.168.1.0/24", help: texts.localNetworks, show: is("site") },
  { key: "localNetworks", label: "Client routes (split tunneling)", net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "192.168.1.0/24", help: texts.localNetworks2, show: is("users") },
  { key: "clientDns", label: "Pushed DNS servers", help: texts.clientDns, net: {}, type: "list", options: fixedObjects, show: (i) => serves(i) || is("users")(i) },
  { key: "clientDns", label: "Pushed DNS servers", net: {}, type: "list", options: fixedObjects, help: texts.clientDns2, show: is("ovpnServer"), more: true },
  { key: "servers", label: "Remote server", type: "list", placeholder: "vpn.example.com:1194", help: texts.servers, show: connects },
  { key: "username", label: "Username", help: texts.username, show: is("ovpnClient") },
  { key: "password", label: "Password", help: texts.password, type: "password", show: is("ovpnClient") },
  { key: "remoteNetworks", label: "Remote subnets", type: "list", options: fixedObjects, placeholder: "10.20.0.0/16", help: texts.remoteNetworks2, show: is("ovpnClient") },
  {
    key: "protocol",
    label: "Protocol",
    type: "choice",
    none: "UDP",
    options: () => [{ value: "tcp", label: "TCP" }],
    help: texts.protocol,
    show: (i) => is("ovpnServer")(i) || (is("ovpnClient")(i) && !i.fresh),
    more: true,
  },
  { key: "port", label: "Listen port", type: "number", placeholder: "1194", help: texts.port, show: is("ovpnServer"), more: true },
  { key: "serverName", label: "Server certificate name (verify-x509-name)", help: texts.serverName2, show: connects, more: true },
  { key: "anyCertificate", label: "Skip server certificate EKU check (remote-cert-tls)", type: "check", help: texts.anyCertificate, show: connects, more: true },
  {
    key: "keyProtection",
    label: "TLS control channel protection",
    type: "choice",
    none: "Off",
    options: () => [
      { value: "tls-auth", label: "tls-auth" },
      { value: "tls-crypt", label: "tls-crypt" },
      { value: "tls-crypt-v2", label: "tls-crypt-v2" },
    ],
    help: texts.keyProtection,
    show: connects,
    more: true,
  },
  { key: "sharedKey", label: "Static key", type: "file", placeholder: "-----BEGIN OpenVPN Static key V1-----", help: texts.sharedKey, show: protects, more: true },
  { key: "keyDirection", label: "Key direction", type: "choice", none: "Bidirectional", options: () => [{ value: "0", label: "0" }, { value: "1", label: "1" }], help: texts.keyDirection, show: (i) => connects(i) && i.keyProtection === "tls-auth", more: true },
  { key: "ciphers", label: "Data ciphers", type: "list", only: true, any: "AES-GCM and ChaCha20-Poly1305", options: choices("aes-256-gcm", "aes-128-gcm", "chacha20-poly1305", "aes-256-cbc", "aes-192-cbc", "aes-128-cbc"), help: texts.ciphers, show: connects, more: true },
  { key: "digest", label: "HMAC digest", type: "choice", none: "SHA-1", options: () => ["sha256", "sha384", "sha512"].map((value) => ({ value, label: value.replace("sha", "SHA-") })), help: texts.digest, show: connects, more: true },
  { key: "framing", label: "Compression framing", type: "check", help: texts.framing, show: connects, more: true },
  {
    key: "encryption",
    label: "Cipher proposals", help: texts.encryption,
    type: "choice",
    none: "Recommended",
    options: () => [
      { value: "modern", label: "Strong (AEAD only)" },
      { value: "compatible", label: "Compatible (legacy ciphers)" },
    ],
    show: is("site", "users"),
  },
  {
    key: "postQuantum",
    label: "Post-quantum key exchange (ML-KEM)",
    type: "choice",
    none: "Preferred",
    options: () => [
      { value: "required", label: "Required" },
      { value: "off", label: "Off" },
    ],
    help: texts.postQuantum,
    show: is("site", "users"),
  },
  { key: "mtu", label: "MTU", help: texts.mtu, type: "number", placeholder: "Automatic", show: (i) => !is("ovpnClient")(i) || !i.fresh, more: true },
];

const openvpnFile: Field = { key: "file", label: "OpenVPN profile (.ovpn)", type: "file", placeholder: "client\nremote vpn.example.com 1194\n…", help: texts.file };

const userField: Field = { key: "user", label: "User", type: "choice", none: "None", options: users, help: texts.user };
const offField: Field = { key: "disabled", label: "Disabled", help: texts.disabled, type: "check" };

const peerFields: Field[] = [
  { key: "name", label: "Name" },
  { key: "description", label: "Description" },
  { key: "publicKey", label: "Peer public key", help: texts.publicKey },
  { key: "networks", label: "Allowed IPs", type: "list", options: fixedObjects, placeholder: "10.20.0.0/16", help: texts.networks },
  { key: "endpoint", label: "Remote server", placeholder: "branch.example.com:51820", help: texts.endpoint },
  { key: "presharedKey", label: "Pre-shared key", type: "password", help: texts.presharedKey2 },
  { key: "keepaliveSeconds", label: "Persistent keepalive (seconds)", type: "number", placeholder: "Off", help: texts.keepaliveSeconds },
  userField,
  expiresField,
  offField,
];

const clientFields: Field[] = [
  { key: "name", label: "EAP username", help: texts.name2 },
  { key: "description", label: "Description" },
  { key: "password", label: "EAP password", type: "password", help: texts.password2 },
  userField,
  expiresField,
  offField,
];

const openvpnFields: Field[] = [
  { key: "name", label: "Name" },
  { key: "description", label: "Description" },
  userField,
  { key: "addresses", label: "Tunnel address", type: "list", placeholder: "10.10.0.2", help: texts.addresses6 },
  { key: "networks", label: "Allowed IPs", type: "list", options: fixedObjects, placeholder: "10.20.0.0/16", help: texts.networks2 },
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
  { key: "file", label: "File", type: "file", placeholder: "[Interface]\nPrivateKey = …", help: texts.file2 },
  { key: "username", label: "Username", help: texts.username2, show: isOpenvpn },
  { key: "password", label: "Password", type: "password", show: isOpenvpn },
  { key: "name", label: "Name", help: texts.name3 },
  { key: "zone", label: "Zone", options: names("zones"), help: texts.zone2 },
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
      <Dialog title={`Client configuration for ${made.name}`} onClose={onClose}>
        <div className="space-y-4">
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
                <Fact label="Server address and remote ID">{made.server}</Fact>
                <Fact label="Username">{made.username}</Fact>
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
    <Dialog title={`Add peer to ${tunnel.name}`} onClose={onClose}>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate(item, { onSuccess: setMade });
        }}
      >
        {add.error && <Notice tone="bad">{[add.error.message, ...((add.error as { problems?: Problem[] }).problems ?? []).map((p) => p.message)].join(". ")}</Notice>}
        {naming.wrap({ key: "name", label: "Name", placeholder: "anna-phone", help: texts.name4 }, item, (f, shown) => (
          <Input field={f} item={shown} config={config} onChange={(v) => setItem({ ...item, name: v })} />
        ))}
        <Input field={userField} item={item} config={config} onChange={(v) => setItem({ ...item, user: v })} />
        <div className="flex justify-end gap-2 border-t border-line pt-4">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit" disabled={add.isPending || !naming.name(item)}>
            Add peer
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
          fields={open.tunnel ? [...tunnelFields, { ...openvpnFile, label: "Replace OpenVPN profile", help: texts.onlyWhenTheServerGave, show: is("ovpnClient"), more: true }] : [kind, { ...openvpnFile, show: is("ovpnClient") }, ...tunnelFields]}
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
        <Panel className="mt-4">
          <p className="px-4 py-4 text-center text-sm text-soft">{page.none}</p>
        </Panel>
      )}
      <div className="mt-4 space-y-4">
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
              <div className="flex flex-wrap items-center justify-between gap-4 border-b border-line px-4 py-4">
                <div className="min-w-0">
                  <h2 className="flex flex-wrap items-center gap-2 font-semibold">
                    <Switch on={!t.disabled} label={`${t.name} is used`} title={t.disabled ? "Turned off. Click to use it" : "In use. Click to turn it off"} disabled={!operate || edit.isPending} onClick={() => edit.mutate((c) => c.interfaces.filter((x) => x.name === t.name).forEach((x) => setOff(x, !t.disabled)))} />
                    {t.name} <Tag>{titles[kind]}</Tag>
                    {changes.some((c) => samePath(c.path, path)) && <Tag tone="warn">edited</Tag>}
                  </h2>
                  <p className="mt-1 text-sm text-soft">
                    {t.description ? `${t.description}. ` : ""}
                    {zone ? `Zone ${zone}` : "No zone, all traffic is dropped"} <OffNote off={!!t.disabled} path={path} className="ml-2" />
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
                      <Plus size={16} /> Add peer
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
              <div className="space-y-3 px-4 py-4 empty:hidden">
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
              <Table head={["Name", "State", "User", ...peerHeads(side === "clients" ? "Remote endpoint" : "Source address"), ...(row ? [""] : [])]} empty={side === "clients" ? "No server to connect to yet." : "Nobody can connect yet."}>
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
      <p className="mt-4 text-sm text-soft">
        {elsewhere.length > 0 && (
          <>
            {elsewhere.map((i) => i.name).join(", ")}: see <Link className="text-link" to={pages[there].to}>{pages[there].title}</Link>.{" "}
          </>
        )}
        Tailscale, Headscale, ZeroTier, Cloudflare Tunnel, Pangolin and ngrok are under <Link className="text-link" to="/interfaces">Interfaces</Link>.
      </p>
      {open?.what === "device" && <AddDevice tunnel={open.tunnel} config={config} onClose={close} />}
      {dialogs}
    </>
  );
}
