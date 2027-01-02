import type { Config } from "./api";
import type { components } from "./schema";

type Interface = components["schemas"]["Interface"];

/** Servers wait for others to connect, clients connect out. */
export type Side = "servers" | "clients";

export const isVpn = (i: Interface) => i.type === "wireguard" || i.type === "ipsec" || i.type === "openvpn";

/** Interfaces with a program behind them that publishes services elsewhere. It asks this firewall for names. */
export const publishes = (i: { type?: unknown }) => ["cloudflared", "pangolin", "ngrok"].includes(String(i.type));
/** Memberships in a network whose controller gives out the addresses. */
export const isMember = (i: { type?: unknown }) => ["tailscale", "zerotier"].includes(String(i.type));
export const isJoined = (i: { type?: unknown }) => publishes(i) || isMember(i);

/** What people call the service behind a tunnel. */
export function serviceOf(i: Interface | undefined, type: string): string {
  if (type === "tailscale" && i?.tailscale?.serverUrl) return "Headscale";
  return { wireguard: "WireGuard", ipsec: "IPsec", openvpn: "OpenVPN", tailscale: "Tailscale", cloudflared: "Cloudflare Tunnel", zerotier: "ZeroTier", pangolin: "Pangolin", ngrok: "ngrok" }[type] ?? type;
}

/** The page a VPN is on, by who starts the connection. Nothing for other interfaces. */
export function sideOf(i: Interface): Side | undefined {
  if (i.type === "wireguard") return i.wireguard?.listenPort ? "servers" : "clients";
  if (i.type === "openvpn") return i.openvpn?.role === "client" ? "clients" : "servers";
  if (i.type === "ipsec") return i.ipsec?.role !== "users" && i.ipsec?.remoteAddress ? "clients" : "servers";
  return undefined;
}

/** The address of the page that shows the connections of a tunnel. */
export function pageOfTunnel(c: Config | undefined, name: string): string {
  const i = c?.interfaces.find((x) => x.name === name);
  const side = i && sideOf(i);
  return side === "clients" ? "/vpn-clients" : i && !side ? "/interfaces" : "/vpn";
}

/** Puts an interface in one zone, which is made when it is not there yet, or in none. before is its old name. */
export function moveToZone(c: Config, name: string, zone: unknown, before = name) {
  const target = String(zone ?? "").trim();
  for (const z of c.zones) {
    // Elsewhere, the order of the interfaces stays as it was.
    if (z.name !== target || before !== name) z.interfaces = z.interfaces.filter((n) => n !== before && n !== name);
  }
  if (!target) return;
  const z = c.zones.find((x) => x.name === target);
  const dns = c.interfaces.some((i) => i.name === name && publishes(i));
  if (!z) c.zones.push({ name: target, interfaces: [name], ...(dns ? { access: ["dns" as const] } : {}) });
  else if (!z.interfaces.includes(name)) z.interfaces.push(name);
}

const words = (v = "") => v.split(",").map((x) => x.trim()).filter(Boolean);
/** With its length, and without the bits after it, as WireGuard itself reads it. */
function network(v: string): string {
  const [address = "", bits] = v.split("/");
  if (address.includes(":")) return bits ? v : `${v}/128`;
  const n = bits === undefined ? 32 : Number(bits);
  const parts = address.split(".").map(Number);
  if (parts.length !== 4 || parts.some((x) => !(x >= 0 && x <= 255)) || !(n >= 0 && n <= 32)) return v;
  return `${parts.map((x, i) => x & (256 - 2 ** (8 - Math.min(8, Math.max(0, n - 8 * i))))).join(".")}/${n}`;
}

/** Reads the file that WireGuard apps import. It throws what is wrong with it. */
export function readWireguard(text: string) {
  const own: Record<string, string> = {};
  const others: Record<string, string>[] = [];
  let at: Record<string, string> | undefined;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/#.*/, "").trim();
    if (!line) continue;
    if (/^\[interface\]$/i.test(line)) at = own;
    else if (/^\[peer\]$/i.test(line)) others.push((at = {}));
    else {
      const cut = line.indexOf("=");
      if (!at || cut < 1) throw new Error(`This is not a WireGuard file. It does not fit: ${line.slice(0, 20)}`);
      const key = line.slice(0, cut).trim().toLowerCase();
      const value = line.slice(cut + 1).trim();
      // These can stand there more than once.
      at[key] = at[key] && ["address", "allowedips"].includes(key) ? `${at[key]}, ${value}` : value;
    }
  }
  if (!own.privatekey) throw new Error("The file has no private key. Ask for the file that is meant for this side");
  if (!own.address) throw new Error("The file has no address for this firewall");
  if (!others.length) throw new Error("The file does not say where to connect to");
  return {
    privateKey: own.privatekey,
    addresses: words(own.address).map((a) => (a.includes("/") ? a : `${a}/${a.includes(":") ? 128 : 32}`)),
    mtu: Number(own.mtu) || undefined,
    peers: others.map((p) => {
      if (!p.publickey || !p.endpoint) throw new Error("A server in the file has no public key or no address to connect to");
      return {
        publicKey: p.publickey,
        presharedKey: p.presharedkey || undefined,
        endpoint: p.endpoint,
        networks: words(p.allowedips).map(network),
        keepaliveSeconds: Number(p.persistentkeepalive) || undefined,
      };
    }),
  };
}
