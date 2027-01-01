/** Arithmetic with IP addresses, for inputs that take only the part of an address that can change. */

export type Ip = { six: boolean; n: bigint };

export function parseIp(s: string): Ip | null {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
    const parts = s.split(".").map(Number);
    return parts.every((p) => p < 256) ? { six: false, n: parts.reduce((n, p) => n * 256n + BigInt(p), 0n) } : null;
  }
  if (!/^[0-9a-f:]+$/i.test(s) || !s.includes(":")) return null;
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const [head, tail] = halves.map((h) => (h ? h.split(":") : [])) as [string[], string[] | undefined];
  const zeros = 8 - head.length - (tail?.length ?? 0);
  if (tail ? zeros < 1 : zeros !== 0) return null;
  const groups = [...head, ...Array<string>(zeros).fill("0"), ...(tail ?? [])];
  return groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g)) ? { six: true, n: groups.reduce((n, g) => n * 65536n + BigInt(`0x${g}`), 0n) } : null;
}

const groupsOf = (n: bigint) => Array.from({ length: 8 }, (_, i) => Number((n >> BigInt(112 - 16 * i)) & 0xffffn));

export function formatIp({ six, n }: Ip): string {
  if (!six) return [24n, 16n, 8n, 0n].map((s) => (n >> s) & 255n).join(".");
  const groups = groupsOf(n);
  // The longest run of zeros gets short, as the firewall writes it.
  let [at, length] = [0, 0];
  for (let i = 0; i < 8; i++) {
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > length) [at, length] = [i, j - i];
  }
  const hex = (g: number[]) => g.map((x) => x.toString(16)).join(":");
  return length > 1 ? `${hex(groups.slice(0, at))}::${hex(groups.slice(at + length))}` : hex(groups);
}

export type Network = {
  six: boolean;
  bits: number;
  first: bigint;
  last: bigint;
  /** What all its addresses start with, such as "192.168.14.". */
  fixed: string;
};

export function parseNetwork(prefix: string): Network | null {
  const [address = "", length = ""] = prefix.split("/");
  const ip = parseIp(address);
  const width = ip?.six ? 128 : 32;
  const bits = Number(length);
  if (!ip || !/^\d+$/.test(length) || bits > width) return null;
  const size = 1n << BigInt(width - bits);
  const first = ip.n - (ip.n % size);
  let fixed: string;
  if (ip.six) {
    const groups = groupsOf(first).slice(0, Math.min(7, Math.floor(bits / 16)));
    while (groups.at(-1) === 0) groups.pop();
    fixed = `${groups.map((g) => g.toString(16)).join(":")}::`;
  } else {
    const whole = Math.min(3, Math.floor(bits / 8));
    fixed = formatIp({ six: false, n: first }).split(".").slice(0, whole).map((p) => `${p}.`).join("");
  }
  return { six: ip.six, bits, first, last: first + size - 1n, fixed };
}

export const inNetwork = (net: Network, ip: Ip | null) => ip !== null && ip.six === net.six && ip.n >= net.first && ip.n <= net.last;

/** Whether a machine can have this address: not that of the network itself, nor the one for everybody in it. */
export const usable = (net: Network, ip: Ip) => net.bits >= (net.six ? 127 : 31) || (ip.n !== net.first && (net.six || ip.n !== net.last));

/** How many groups of an IPv6 address the network leaves open. */
const open = (net: Network) => 8 - Math.min(7, Math.floor(net.bits / 16));

/** What follows the fixed part, or undefined when s is not an address in this network. An address can still be half typed. */
export function hostPart(net: Network, s: string): string | undefined {
  if (!net.six) {
    if (s.includes("-")) {
      const ends = s.split("-").map((e) => (e ? hostPart(net, e) : ""));
      return ends.length === 2 && !ends.includes(undefined) ? ends.join("-") : undefined;
    }
    const rest = s.slice(net.fixed.length);
    return s.startsWith(net.fixed) && /^[\d.]*$/.test(rest) && (!parseIp(s) || inNetwork(net, parseIp(s))) ? rest : undefined;
  }
  const ip = parseIp(s);
  if (!ip || !inNetwork(net, ip)) return undefined;
  const groups = groupsOf(ip.n).slice(8 - open(net));
  while (groups.length > 1 && groups[0] === 0) groups.shift();
  return groups.map((g) => g.toString(16)).join(":");
}

/** Puts a typed host part behind the fixed part. Text that is more than that, such as a whole address or a name, stays as it is. */
export function withHost(net: Network, text: string): string {
  const t = text.trim();
  if (!t) return "";
  // A range, such as 100-199.
  const ends = t.split("-");
  if (!net.six && ends.length === 2 && ends[0]) return ends.every((e) => /^[\d.]*$/.test(e)) ? ends.map((e) => withHost(net, e)).join("-") : t;
  if (!net.six) return /^[\d.]+$/.test(t) && t.split(".").length < 4 ? net.fixed + t : t;
  const groups = t.split(":").filter(Boolean);
  if (t.includes("::") || t.startsWith(":") || groups.length > open(net) || !groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return t;
  const n = groups.reduce((n, g) => n * 65536n + BigInt(`0x${g}`), 0n);
  // Typed groups are whole ones, also where the network decides a part of the first.
  const typed = BigInt(16 * groups.length);
  return formatIp({ six: true, n: ((net.first >> typed) << typed) + n });
}
