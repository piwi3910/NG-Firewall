import assert from "node:assert/strict";
import { test } from "node:test";
import { caughtUp, offered } from "../src/later.ts";

const board = (id, ...kinds) => ({ id, name: id, cards: kinds.map((kind, i) => ({ id: String(i), kind, width: 4, height: 3 })) });
const kinds = (d) => d.dashboards.map((b) => b.cards.map((c) => c.kind));

test("dashboards that somebody arranged get the newer cards once", () => {
  assert.deepEqual(kinds(caughtUp({ dashboards: [board("status", "system"), board("network", "lines")] })), [["system"], [...offered, "lines"]]);
  assert.deepEqual(kinds(caughtUp({ dashboards: [board("mine", "system")] })), [[...offered, "system"]]);
  assert.deepEqual(kinds(caughtUp({ dashboards: [board("mine", "routing-table")] })), [["routing-neighbors", "routing-table"]]);
  // Somebody removed them.
  assert.deepEqual(kinds(caughtUp({ offered, dashboards: [board("network", "lines")] })), [["lines"]]);
  // Nobody arranged anything, or removed all dashboards.
  assert.deepEqual(caughtUp({}), {});
  assert.deepEqual(caughtUp({ dashboards: [] }), { dashboards: [] });
});
