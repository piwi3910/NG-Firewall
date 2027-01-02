import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { diagrams } from "../src/flows.ts";
import { sideOf } from "../src/tunnels.ts";

const all = diagrams(sideOf);
const empty = { interfaces: [], zones: [], addresses: [], services: [], policies: [], routes: [], dns: { forwarders: [] }, ntp: { servers: [] } };
const menu = new Set([...readFileSync(new URL("../src/main.tsx", import.meta.url), "utf8").matchAll(/\{ to: "([^"]+)", label:/g)].map((m) => m[1]));
const links = (flow) => flow.flatMap((s) => [s.to, ...(s.parts ?? []).map((p) => p.to)]).filter(Boolean);

test("each page has at most one diagram, and its diagram shows where it is", () => {
  const seen = new Set();
  for (const d of all) {
    const to = links(d.draw(empty, {}));
    for (const p of d.pages) {
      assert.ok(menu.has(p), `${d.title}: there is no page ${p}`);
      assert.ok(!seen.has(p), `${p} has two diagrams`);
      seen.add(p);
      assert.ok(to.includes(p), `${d.title} does not show ${p}`);
    }
    for (const p of to) assert.ok(menu.has(p), `${d.title} links to ${p}, which is not in the menu`);
  }
  assert.equal(new Set(all.map((d) => d.title)).size, all.length);
});

test("boxes and steps take turns, and names in a box differ", () => {
  for (const d of all) {
    const flow = d.draw(empty, {});
    assert.ok(flow.length >= 5 && flow.length % 2 === 1, d.title);
    flow.forEach((s, i) => assert.equal("step" in s, i % 2 === 1, d.title));
    for (const s of flow) if (s.parts) assert.equal(new Set(s.parts.map((p) => p.name)).size, s.parts.length, `${d.title}: ${s.name}`);
  }
});

test("what is disabled does not count, and what is down shows", () => {
  const draw = (page, c, live = {}) => all.find((d) => d.pages.includes(page)).draw({ ...empty, ...c }, live);
  const part = (flow, name) => flow.flatMap((s) => s.parts ?? []).find((p) => p.name === name);
  const policies = [{ name: "a", from: "lan", to: "wan", action: "allow", ips: "block" }, { name: "b", from: "lan", to: "wan", action: "allow", ips: "block", disabled: true }];
  assert.equal(part(draw("/ips", { policies, ips: { enabled: true } }), "Intrusion prevention").value, 1);
  assert.equal(part(draw("/ips", { policies }), "Intrusion prevention").off, true);
  const bgp = part(draw("/routing", { routing: { bgp: { as: 65001 } } }, { neighbors: [{ protocol: "bgp", up: true }, { protocol: "bgp", up: false }, { protocol: "ospf", up: false }] }), "BGP");
  assert.deepEqual([bgp.value, bgp.tone], ["1/2 up", "warn"]);
});
