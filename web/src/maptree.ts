import type { components } from "./schema";

type Equipment = components["schemas"]["MapEquipment"];
type Port = components["schemas"]["MapPort"];

/** What the tree needs to know of a device. */
export type Leaf = { key: string; interface: string; device: { mac?: string; addresses: string[] } };
/** A port of the firewall, or equipment, with everything that is reached through it. */
export type Branch<S extends Leaf> = {
  key: string;
  port?: Port;
  equipment?: Equipment;
  /** The equipment itself, if the firewall found it as a device too. */
  self?: S;
  branches: Branch<S>[];
  devices: S[];
};

/**
 * Hangs devices below the equipment they are connected to. The answer also has those with no place, such as over a VPN.
 * Where nobody knows the switch of a device, it is at the port that leads to its network. A single switch that only LLDP knows is the
 * exception: it cannot tell what is at its ports, so all that comes through the port is behind it.
 */
export function plant<S extends Leaf>(ports: Port[], equipment: Equipment[], spots: S[]): { roots: Branch<S>[]; elsewhere: S[] } {
  const branches = new Map<string, Branch<S>>();
  const at = new Map<string, Branch<S>>();
  for (const e of equipment) {
    const b: Branch<S> = { key: `equipment ${e.id}`, equipment: e, branches: [], devices: [] };
    branches.set(e.id, b);
    for (const mac of e.devices) at.set(mac, b);
  }
  const roots: Branch<S>[] = ports.map((port) => ({ key: `port ${port.port}`, port, branches: [], devices: [] }));
  const lost: Branch<S> = { key: "lost", branches: [], devices: [] };
  for (const e of equipment) {
    const above = (e.above && branches.get(e.above)) || roots.find((r) => r.port?.port === e.root) || lost;
    above.branches.push(branches.get(e.id)!);
  }
  const elsewhere: S[] = [];
  for (const s of spots) {
    const own = (s.device.mac && branches.get(s.device.mac)) || [...branches.values()].find((b) => b.equipment!.address && s.device.addresses.includes(b.equipment!.address));
    if (own) {
      own.self ??= s;
      continue;
    }
    const known = s.device.mac ? at.get(s.device.mac) : undefined;
    const root = roots.find((r) => s.interface && r.port?.interfaces.includes(s.interface));
    const only = root?.branches.length === 1 && !root.branches[0]!.equipment!.controller ? root.branches[0] : undefined;
    const place = known ?? only ?? root;
    if (place) place.devices.push(s);
    else elsewhere.push(s);
  }
  if (lost.branches.length) roots.push(lost);
  return { roots, elsewhere };
}

/** Everything reached through a branch, and the equipment on the way. */
export const reached = <S extends Leaf>(b: Branch<S>): S[] => [...(b.self ? [b.self] : []), ...b.devices, ...b.branches.flatMap(reached)];

/** Leaves only what fits, and the way there. */
export function prune<S extends Leaf>(list: Branch<S>[], fits: (s: S) => boolean, called: (b: Branch<S>) => boolean): Branch<S>[] {
  return list.flatMap((b) => {
    if (called(b)) return [b];
    const left = { ...b, branches: prune(b.branches, fits, called), devices: b.devices.filter(fits) };
    return left.branches.length || left.devices.length || (b.self && fits(b.self)) ? [left] : [];
  });
}

export type Placed<S extends Leaf> = { branch: Branch<S>; depth: number; middle: number; parent?: Placed<S>; rows: { spot: S; middle: number }[] };

/** Gives every branch and every device that is shown its height on the map. */
export function arrange<S extends Leaf>(roots: Branch<S>[], shown: (b: Branch<S>) => S[], card: number, row: number, top: number): { placed: Placed<S>[]; height: number } {
  const placed: Placed<S>[] = [];
  const walk = (b: Branch<S>, depth: number, from: number, parent?: Placed<S>): number => {
    const me: Placed<S> = { branch: b, depth, middle: 0, parent, rows: [] };
    placed.push(me);
    let y = from;
    for (const spot of shown(b)) {
      me.rows.push({ spot, middle: y + row / 2 });
      y += row;
    }
    if (me.rows.length && b.branches.length) y += 8;
    for (const c of b.branches) y = walk(c, depth + 1, y, me);
    const end = Math.max(y, from + card);
    // In the middle of what it leads to, which is not always the middle of the space.
    const below = [...me.rows.map((r) => r.middle), ...placed.filter((p) => p.parent === me).map((p) => p.middle)];
    const middle = below.length ? (Math.min(...below) + Math.max(...below)) / 2 : (from + end) / 2;
    me.middle = Math.min(Math.max(middle, from + card / 2), end - card / 2);
    return end;
  };
  let y = top;
  for (const r of roots) y = walk(r, 0, y) + 6;
  return { placed, height: y };
}
