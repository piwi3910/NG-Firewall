import { useQuery } from "@tanstack/react-query";
import { Download, ExternalLink, KeyRound, Pencil, Plus, Trash2 } from "lucide-react";
import { type ReactNode, useContext, useEffect, useState } from "react";
import { createPortal } from "react-dom";
import type { components } from "../schema";
import { type Config, type Problem, client, drop, samePath, take, useAction, useDraft, useEdit, useRights } from "../api";
import { Words } from "../collection";
import { Editor, ended, expiresField, type Field, Input, type Item, useNaming } from "../form";
import { Making } from "../making";
import { OffNote, offRow, setOff, Turn } from "../turn";
import { Button, Cell, CopyButton, Dialog, IconButton, Notice, PageHead, Panel, Switch, Table, Tag, bytes, when } from "../ui";
import { PhonePanel } from "./phones";
import { isIpv6, names } from "./collections";
import { certificates, fixedObjects, users } from "../objects";
import { Trust } from "./certificates";

type Schemas = components["schemas"];
type Interface = Schemas["Interface"];
type Client = Schemas["VpnClient"];
type Kind = "wireguard" | "site" | "users" | "tailscale" | "cloudflared";

const kinds: Record<Kind, string> = {
  wireguard: "WireGuard: devices and other firewalls",
  site: "IPsec to another firewall",
  users: "IPsec for people, with the VPN client of their system",
  tailscale: "Tailscale: join your Tailscale network",
  cloudflared: "Cloudflare Tunnel: publish services without an open port",
};
const titles: Record<Kind, string> = { wireguard: "WireGuard", site: "IPsec to another firewall", users: "IPsec for people", tailscale: "Tailscale", cloudflared: "Cloudflare Tunnel" };

const isTunnel = (i: Interface) => i.type === "wireguard" || i.type === "ipsec" || i.type === "tailscale" || i.type === "cloudflared";
const kindOf = (i: Interface): Kind => (i.type === "wireguard" || i.type === "tailscale" || i.type === "cloudflared" ? i.type : i.ipsec?.role === "users" ? "users" : "site");
const is = (...k: Kind[]) => (i: Item) => k.includes(i.kind as Kind);

// These belong to the interface itself. All other fields are settings of its type.
const outer = ["name", "description", "addresses", "mtu"];

const tunnelFields: Field[] = [
  { key: "kind", label: "Type", type: "choice", options: () => Object.entries(kinds).map(([value, label]) => ({ value, label })) },
  { key: "name", label: "Name", help: "Up to 15 letters, digits and dashes, such as vpn0" },
  { key: "description", label: "Description" },
  { key: "zone", label: "Zone", options: names("zones"), help: "Choose a zone or type a new name. Policies of this zone decide what the tunnel may reach" },
  { key: "addresses", label: "Address of this firewall in the tunnel", net: { take: "new", only: "ipv4" }, type: "list", placeholder: "10.8.0.1/24", help: "Devices get an address from the same network", show: is("wireguard") },
  { key: "addresses", label: "Address of this firewall in the tunnel", type: "list", placeholder: "10.255.0.1/30", help: "Usually not needed", show: is("site") },
  { key: "addresses", label: "Address of this firewall in the tunnel", type: "list", placeholder: "10.9.0.1/24", help: "Optional. It can be in the network for users", show: is("users") },
  { key: "addresses", label: "Address of this firewall towards the tunnel", type: "list", placeholder: "10.255.77.1/30", help: "Any unused network. The tunnel gets the next address, and published servers see it as the sender", show: is("cloudflared") },
  { key: "token", label: "Token", type: "password", help: "The Cloudflare dashboard shows it for the tunnel. The zone needs access to DNS and a policy to the internet, plus policies to what you publish", show: is("cloudflared") },
  { key: "listenPort", label: "Port", type: "number", placeholder: "51820", help: "Others connect to this UDP port. Empty means this firewall only connects to others", show: is("wireguard") },
  { key: "publicAddress", label: "Internet name or address of this firewall", placeholder: "vpn.example.com", help: "Goes into the settings of new devices", show: is("wireguard") },
  { key: "clientNetworks", label: "Networks that devices reach through the tunnel", net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "192.168.1.0/24", help: "Used for new devices. Empty sends all their traffic through the tunnel", show: is("wireguard") },
  { key: "serverName", label: "Internet name or address of this firewall", placeholder: "vpn.example.com", help: "People enter this as the server", show: is("users") },
  { key: "certificate", label: "Certificate", type: "choice", none: "One that the firewall makes", options: certificates, help: "With one from a public authority, devices need nothing installed. It must have the name above. Windows needs one with an RSA key", show: is("users") },
  { key: "addressPool", label: "Network for users", net: { take: "pool", only: "ipv4" }, placeholder: "10.9.0.0/24", help: "Each connection gets an address from it", show: is("users") },
  { key: "addressPoolIpv6", label: "IPv6 network for users", placeholder: "fd00:9::/64", help: "Each connection gets an address from it too. Empty means only IPv4", show: is("users") },
  { key: "remoteAddress", label: "Internet name or address of the other firewall", options: fixedObjects, placeholder: "branch.example.com", help: "Empty means the other firewall connects to this one", show: is("site") },
  { key: "remoteId", label: "Name the other firewall gives itself", help: "Optional when its address is an IP address", show: is("site") },
  { key: "localId", label: "Name this firewall gives itself", placeholder: "Its address", show: is("site") },
  { key: "presharedKey", label: "Shared secret", type: "password", help: "The same on both firewalls", show: is("site") },
  { key: "remoteNetworks", label: "Networks on the other side", type: "list", options: fixedObjects, placeholder: "10.20.0.0/16", help: "Empty means all. Then add static routes into the tunnel", show: is("site") },
  { key: "localNetworks", label: "Networks on this side", net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "192.168.1.0/24", help: "Empty means all", show: is("site") },
  { key: "localNetworks", label: "Networks that people reach through the tunnel", net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "192.168.1.0/24", help: "Empty sends all their traffic through the tunnel", show: is("users") },
  { key: "clientDns", label: "DNS servers for devices", net: {}, type: "list", options: fixedObjects, show: is("wireguard", "users") },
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
  { key: "networks", label: "Networks that the Tailscale network can reach", net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "192.168.1.0/24", help: "Approve them on its admin page too", show: is("tailscale") },
  { key: "acceptRoutes", label: "Use the networks that other devices offer", type: "check", show: is("tailscale") },
  { key: "exitNode", label: "Offer to be an exit node", type: "check", help: "Other devices can then use the internet through this firewall, if a policy allows it", show: is("tailscale") },
  { key: "authKey", label: "Auth key", type: "password", help: "Optional. Without one, this page shows where to sign in after the commit", show: is("tailscale") },
  { key: "serverUrl", label: "Own coordination server", placeholder: "Tailscale", help: "Only for a server of your own, such as Headscale", show: is("tailscale") },
  { key: "mtu", label: "MTU", type: "number", placeholder: "Automatic", show: is("wireguard", "site", "users") },
];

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

function toForm(i: Interface, c: Config): Item {
  const settings = { ...(i.wireguard ?? i.ipsec ?? i.tailscale ?? i.cloudflared) } as Item;
  for (const k of ["role", "peers", "clients"]) delete settings[k];
  const own = Object.fromEntries(outer.map((k) => [k, i[k as keyof Interface]]).filter(([, v]) => v !== undefined));
  return { ...settings, ...own, kind: kindOf(i), zone: c.zones.find((z) => z.interfaces.includes(i.name))?.name ?? "" };
}

/** Writes the form back, and puts the tunnel in its zone. */
function store(c: Config, item: Item, before?: string) {
  const { kind, zone, ...rest } = item;
  const old = c.interfaces.find((i) => i.name === before);
  if (before && !old) throw new Error("This tunnel does not exist any more. Close this and add it again if you still need it.");
  const settings = Object.fromEntries(Object.entries(rest).filter(([k]) => !outer.includes(k)));
  const own = Object.fromEntries(Object.entries(rest).filter(([k]) => outer.includes(k)));
  const addresses = (own.addresses as string[] | undefined)?.length ? own.addresses : undefined;
  // What this form does not show stays as it is.
  const hidden = (k: string) => tunnelFields.some((f) => f.key === k) && !tunnelFields.some((f) => f.key === k && (f.show?.(item) ?? true));
  const others = Object.fromEntries(Object.entries(old ?? {}).filter(([k]) => (!outer.includes(k) || hidden(k)) && !["type", "mode", "wireguard", "ipsec", "tailscale", "cloudflared"].includes(k)));
  // Interfaces can set IPv6 apart. The mode is then about IPv4 alone, so only a change of the addresses changes it.
  const list = addresses as string[] | undefined;
  const unchanged = hidden("addresses") || JSON.stringify(old?.addresses ?? []) === JSON.stringify(list ?? []);
  const four = old?.ipv6Mode ? list?.some((a) => !isIpv6(a, c)) : list;
  const mode = old && unchanged ? old.mode : four ? "static" : "none";
  const next = { ...others, ...own, ...(hidden("addresses") ? {} : { addresses }), mode, type: kind === "wireguard" || kind === "tailscale" || kind === "cloudflared" ? kind : "ipsec" } as Interface;
  if (kind === "wireguard") next.wireguard = { ...settings, peers: old?.wireguard?.peers };
  else if (kind === "tailscale") next.tailscale = settings;
  else if (kind === "cloudflared") next.cloudflared = settings;
  else next.ipsec = { ...settings, role: kind as "site" | "users", clients: kind === "users" ? old?.ipsec?.clients : undefined };
  if (old) c.interfaces[c.interfaces.indexOf(old)] = next;
  else c.interfaces.push(next);
  const target = String(zone ?? "").trim();
  for (const z of c.zones) {
    // Elsewhere, the order of the interfaces stays as it was.
    if (z.name !== target || before !== next.name) z.interfaces = z.interfaces.filter((n) => n !== before && n !== next.name);
  }
  if (!target) return;
  const z = c.zones.find((x) => x.name === target);
  if (!z) c.zones.push({ name: target, interfaces: [next.name], ...(kind === "cloudflared" ? { access: ["dns" as const] } : {}) });
  else if (!z.interfaces.includes(next.name)) z.interfaces.push(next.name);
}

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
  const naming = useNaming({ of: "vpnPeers", config, taken: (tunnel.wireguard?.peers ?? tunnel.ipsec?.clients ?? []).map((p) => p.name) });
  const add = useAction((i: Item) => take(client.POST("/vpn/{interface}/clients", { params: { path: { interface: tunnel.name } }, body: { name: naming.name(i), user: (i.user as string) || undefined } })));
  if (made) {
    const file = made.config && URL.createObjectURL(new Blob([made.config], { type: "text/plain" }));
    return (
      <Dialog title={`Settings for ${made.name}`} onClose={onClose}>
        <div className="space-y-5">
          <Notice tone="warn">This is shown only once. Commit the draft to let the device connect.</Notice>
          {made.config ? (
            <>
              <p>Import this in the WireGuard app of the device.</p>
              <pre data-private className="overflow-x-auto rounded-sm bg-hover p-4 font-mono text-sm">{made.config}</pre>
              <div className="flex flex-wrap justify-end gap-2">
                <CopyButton text={made.config} />
                <a className="az-btn az-btn--primary" href={file} download={`${made.name.slice(0, 15)}.conf`}>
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

type Open = { what: "tunnel"; tunnel?: Interface } | { what: "peer"; tunnel: Interface; peer?: Item } | { what: "device"; tunnel: Interface };

export function Vpn() {
  const draft = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const live = useQuery({ queryKey: ["vpn"], queryFn: () => take(client.GET("/status/vpn")), refetchInterval: 5000 });
  // Another dialog asks for the one of a tunnel, or of a device or firewall in it.
  const asked = useContext(Making);
  const [open, setOpen] = useState<Open | null>(() => {
    const [name, type, , peer] = asked?.at ?? [];
    const tunnel = draft.data?.config.interfaces.find((i) => i.name === name);
    if (!tunnel) return null;
    const found = ((type === "wireguard" ? tunnel.wireguard?.peers : tunnel.ipsec?.clients) as Item[] | undefined)?.find((p) => p.name === peer);
    if (peer && (type === "wireguard" || type === "ipsec") && !found) return null;
    return found ? { what: "peer", tunnel, peer: found } : { what: "tunnel", tunnel };
  });
  const gone = !!asked && !!draft.data && !open;
  useEffect(() => {
    if (gone) asked?.onDone();
  }, [gone]);
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config, problems, changes } = draft.data;
  const tunnels = config.interfaces.filter(isTunnel);
  const close = () => (asked ? asked.onDone() : setOpen(null));
  const list = (c: Config, t: Interface) => {
    const i = c.interfaces.find((x) => x.name === t.name);
    if (i?.wireguard) return (i.wireguard.peers ??= []) as Item[];
    if (i?.ipsec) return (i.ipsec.clients ??= []) as Item[];
    throw new Error("Someone else removed this tunnel");
  };
  const remove = (t: Interface) =>
    edit.mutateAsync((c) => {
      c.interfaces = c.interfaces.filter((i) => i.name !== t.name);
      for (const z of c.zones) z.interfaces = z.interfaces.filter((n) => n !== t.name);
    });
  const dialogs = (
    <>
      {open?.what === "tunnel" && (
        <Editor
          title={open.tunnel ? `Edit tunnel ${open.tunnel.name}` : "Add tunnel"}
          fields={open.tunnel ? tunnelFields.filter((f) => f.key !== "kind") : tunnelFields}
          initial={open.tunnel ? toForm(open.tunnel, config) : { name: "", kind: "wireguard", zone: "vpn", listenPort: 51820 }}
          config={config}
          // The form is flat, so leave out the part of the path that names the type.
          problems={problems.filter((p) => p.path[0] === "interfaces").map((p) => ({ ...p, path: p.path.filter((w, n) => n !== 2 || (w !== "wireguard" && w !== "ipsec" && w !== "tailscale" && w !== "cloudflared")) }))}
          path={open.tunnel ? ["interfaces", open.tunnel.name] : []}
          keyField="name"
          of="interfaces"
          taken={config.interfaces.filter((i) => i.name !== open.tunnel?.name).map((i) => i.name)}
          onClose={close}
          onDelete={asked && open.tunnel ? () => remove(open.tunnel!).then(close) : undefined}
          onSave={(item) => edit.mutateAsync((c) => store(c, item, open.tunnel?.name))}
        />
      )}
      {open?.what === "peer" && (
        <Editor
          title={open.peer ? `Edit ${String(open.peer.name)}` : `Add firewall to ${open.tunnel.name}`}
          fields={kindOf(open.tunnel) === "wireguard" ? peerFields : clientFields}
          initial={open.peer ?? { name: "", publicKey: "" }}
          config={config}
          problems={problems}
          path={open.peer ? ["interfaces", open.tunnel.name, open.tunnel.type, kindOf(open.tunnel) === "wireguard" ? "peers" : "clients", String(open.peer.name)] : []}
          keyField="name"
          of="vpnPeers"
          taken={((open.tunnel.wireguard?.peers ?? open.tunnel.ipsec?.clients ?? []) as Item[]).filter((p) => p.name !== open.peer?.name).map((p) => String(p.name))}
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
      <PageHead title="VPN" about="WireGuard, IPsec, Tailscale and Cloudflare Tunnel: tunnels to other firewalls and to your own devices. A tunnel belongs to a zone, and only policies let its traffic through.">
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
      <PhonePanel />
      {tunnels.length === 0 && (
        <Panel className="mt-6">
          <p className="px-5 py-12 text-center text-sm text-soft">No tunnels yet.</p>
        </Panel>
      )}
      <div className="mt-6 space-y-6">
        {tunnels.map((t) => {
          const kind = kindOf(t);
          const now = live.data?.find((s) => s.interface === t.name);
          const zone = config.zones.find((z) => z.interfaces.includes(t.name))?.name;
          const path = ["interfaces", t.name];
          const settings = t.type;
          const row = operate && (kind === "wireguard" || kind === "users");
          const inner = kind === "wireguard" ? "peers" : "clients";
          const entries = (kind === "wireguard" ? t.wireguard?.peers : kind === "users" ? t.ipsec?.clients : kind === "tailscale" || kind === "cloudflared" ? now?.peers : [{ name: t.ipsec?.remoteId || t.ipsec?.remoteAddress || "Other firewall", networks: t.ipsec?.remoteNetworks }]) as Item[] | undefined;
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
                      <Plus size={16} /> Add firewall
                    </Button>
                  )}
                  {row && (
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
                {now?.loginUrl && (
                  <a className="az-btn az-btn--primary" href={now.loginUrl} target="_blank" rel="noreferrer">
                    <ExternalLink size={16} /> Sign in to Tailscale
                  </a>
                )}
                {now?.addresses && (
                  <p className="text-sm text-soft">
                    Addresses of this firewall <Words of={now.addresses} any="—" />
                  </p>
                )}
                {now?.publicKey && (
                  <p className="flex flex-wrap items-center gap-2 text-sm text-soft">
                    <KeyRound size={14} aria-hidden /> Public key of this firewall <span className="font-mono break-all text-ink">{now.publicKey}</span>
                  </p>
                )}
              </div>
              <Table head={["Name", "State", "User", "Addresses", "Connects from", "Last seen", "Received", "Sent", ...(row ? [""] : [])]} empty={kind === "tailscale" ? "No other devices yet." : kind === "cloudflared" ? "Commit the draft to start it." : "Nobody can connect yet."}>
                {(entries ?? []).map((e, n) => {
                  const name = String(e.name);
                  const s = kind === "site" ? now?.peers[0] : now?.peers.find((p) => p.name === name);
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
                        {kind !== "site" &&
                          problems
                            .filter((p) => samePath(p.path, [...path, settings, inner, name]))
                            .map((p) => (
                              <p key={p.message} className="mt-1 max-w-sm text-xs text-bad">
                                {p.message}
                              </p>
                            ))}
                      </Cell>
                      <Cell>{e.disabled ? <Tag>off</Tag> : ended(e.expires) ? <Tag tone="warn">expired</Tag> : s ? <Tag tone={s.connected ? "good" : "plain"}>{s.connected ? "connected" : "not connected"}</Tag> : <Tag>not committed</Tag>}
                        {s?.connected && s.postQuantum !== undefined && <p className="mt-1 text-xs text-soft">{s.postQuantum ? "Post-quantum keys" : "No post-quantum keys"}</p>}
                      </Cell>
                      <Cell>{String(e.user ?? "") || "—"}</Cell>
                      <Cell>
                        <Words of={s?.addresses ?? e.networks} any="—" />
                      </Cell>
                      <Cell className="font-mono text-xs">{s?.endpoint ?? "—"}</Cell>
                      <Cell>{s?.since ? when(s.since) : "—"}</Cell>
                      <Cell className="whitespace-nowrap tabular-nums">{s ? bytes(s.rxBytes) : "—"}</Cell>
                      <Cell className="whitespace-nowrap tabular-nums">{s ? bytes(s.txBytes) : "—"}</Cell>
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
      {open?.what === "device" && <AddDevice tunnel={open.tunnel} config={config} onClose={close} />}
      {dialogs}
    </>
  );
}
