import assert from "node:assert/strict";
import { test } from "node:test";
import { importable, importAll, plannedIn } from "../src/ipam.ts";

const object = (name, ...values) => ({ name, type: "static", values });
const config = (addresses, more) => ({ interfaces: [], zones: [], policies: [], addresses, ...more });
const lan = { subnets: [{ name: "lan", prefix: "10.1.0.0/24" }] };
const names = (c) => importable(c).map((x) => x.name);

test("lists what IPAM has as address objects", () => {
  const c = config([], { ...lan, allocations: [{ name: "pool", subnet: "lan", address: "10.1.0.100-10.1.0.199", use: "dhcp" }] });
  assert.deepEqual(plannedIn(c).map((p) => [p.list, p.name, p.value]), [["subnets", "lan", "10.1.0.0/24"], ["allocations", "pool", "10.1.0.100-10.1.0.199"]]);
});

test("offers only objects that fit in IPAM as they are", () => {
  const c = config(
    [
      object("nas", "10.1.0.10"), object("same-nas", "10.1.0.20"), object("slash", "10.1.0.11/32"), object("range", "10.1.0.30-10.1.0.39"),
      object("gateway", "10.1.0.1"), object("broadcast", "10.1.0.255"), object("two", "10.1.0.12", "10.1.0.13"), object("web", "203.0.113.5"),
      object("lan-again", "10.1.0.0/24"), object("internet", "0.0.0.0/0"), object("servers", "10.2.0.0/24"), object("host-bits", "10.2.0.1/24"), object("pool-part", "10.1.0.150"),
      { name: "group", type: "group", members: ["nas"] }, { name: "dns", type: "dns", values: ["example.com"] },
    ],
    { ...lan, allocations: [{ name: "a", subnet: "lan", address: "10.1.0.20" }, { name: "pool", subnet: "lan", address: "10.1.0.100-10.1.0.199", use: "dhcp" }] },
  );
  assert.deepEqual(names(c).sort(), ["nas", "range", "servers", "slash"]);
});

test("moves objects under their names, larger networks first", () => {
  const c = config([object("nas", "10.1.2.10/32"), { ...object("servers", "10.1.2.0/24"), description: "Rack 1" }, object("site", "10.1.0.0/16"), object("both", "10.9.0.1", "10.9.0.2")]);
  importAll(c, names(c));
  assert.deepEqual(c.subnets, [{ name: "site", prefix: "10.1.0.0/16" }, { name: "servers", description: "Rack 1", prefix: "10.1.2.0/24" }]);
  // The address fits now that its subnet is there.
  assert.deepEqual(names(c), ["nas"]);
  importAll(c, ["nas"]);
  assert.deepEqual(c.allocations, [{ name: "nas", subnet: "servers", address: "10.1.2.10", use: "device" }]);
  assert.deepEqual(c.addresses.map((a) => a.name), ["both"]);
});

test("a new subnet takes over what lies in it, and the address of the firewall", () => {
  const c = config([object("servers", "10.1.0.64/26")], { ...lan, interfaces: [{ name: "eth1", addresses: ["10.1.0.126/26"] }], allocations: [{ name: "a", subnet: "lan", address: "10.1.0.70" }] });
  importAll(c, ["servers"]);
  assert.deepEqual(c.subnets[1], { name: "servers", prefix: "10.1.0.64/26", gateway: "10.1.0.126" });
  assert.equal(c.allocations[0].subnet, "servers");
  // It would cut a range in two.
  assert.deepEqual(names(config([object("half", "10.1.0.0/25")], { ...lan, allocations: [{ name: "r", subnet: "lan", address: "10.1.0.100-10.1.0.199" }] })), []);
});

test("leaves VRFs alone, because an object does not say which one it means", () => {
  assert.deepEqual(names(config([object("nas", "10.1.0.10")], { subnets: [{ name: "lan", prefix: "10.1.0.0/24", vrf: "blue" }] })), []);
});
