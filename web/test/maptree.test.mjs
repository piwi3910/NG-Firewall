import assert from "node:assert/strict";
import { test } from "node:test";
import { arrange, plant, prune, reached } from "../src/maptree.ts";

const device = (mac, iface = "lan") => ({ key: mac, interface: iface, device: { mac, addresses: [] } });
const ports = [{ port: "eth1", up: true, lldp: true, interfaces: ["lan", "guest"] }, { port: "eth2", up: true, lldp: true, interfaces: ["lab"] }];
const box = (id, more = {}) => ({ id, name: id, kind: "switch", up: true, sure: true, controller: "home", root: "eth1", devices: [], ...more });
const equipment = [box("a", { devices: ["d1"] }), box("b", { above: "a", abovePort: "3", devices: ["d2", "d3"], address: "192.0.2.3" }), box("closet", { root: "eth2", controller: undefined }), box("far", { root: undefined, sure: false })];

test("devices hang below the equipment they are connected to", () => {
  const spots = [device("d1"), device("d2"), device("d3", ""), device("d4"), device("d5", "lab"), device("vpn", "wg0"), { key: "x", interface: "lan", device: { mac: "x", addresses: ["192.0.2.3"] } }];
  const { roots, elsewhere } = plant(ports, equipment, spots);
  const keys = (b) => b.devices.map((s) => s.key);
  assert.deepEqual(roots.map((r) => r.key), ["port eth1", "port eth2", "lost"]);
  assert.deepEqual(keys(roots[0]), ["d4"]); // no switch knows it
  const a = roots[0].branches[0];
  assert.deepEqual([keys(a), keys(a.branches[0]), a.branches[0].self.key], [["d1"], ["d2", "d3"], "x"]);
  assert.deepEqual(keys(roots[1].branches[0]), ["d5"]); // behind the only switch there
  assert.deepEqual(elsewhere.map((s) => s.key), ["vpn"]);
  assert.equal(reached(roots[0]).length, 5);

  const found = prune(roots, (s) => s.key === "d3", () => false);
  assert.deepEqual([found.length, keys(found[0]), keys(found[0].branches[0].branches[0])], [1, [], ["d3"]]);

  const { placed, height } = arrange(roots, (b) => b.devices, 60, 30, 0);
  const all = placed.flatMap((p) => p.rows.map((r) => r.middle)).sort((x, y) => x - y);
  assert.ok(all.every((y, i) => i === 0 || y - all[i - 1] >= 30), "devices on top of each other");
  for (const depth of [0, 1, 2]) {
    const column = placed.filter((p) => p.depth === depth).map((p) => p.middle).sort((x, y) => x - y);
    assert.ok(column.every((y, i) => y >= 30 && y <= height - 30 && (i === 0 || y - column[i - 1] >= 60)), `cards on top of each other: ${column}`);
  }
});
