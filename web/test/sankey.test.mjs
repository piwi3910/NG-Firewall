import assert from "node:assert/strict";
import { test } from "node:test";
import { others, sankey } from "../src/sankey.ts";

const p = (a, b, c, value) => ({ names: [a, b, c], value });
const paths = [p("mac", "steam", "NL", 180), p("mac", "office", "IE", 32), p("tv", "netflix", "NL", 48), ...Array.from({ length: 60 }, (_, i) => p(`d${i}`, "https", "NL", 0.1 + i / 1000))];

test("boxes of a column do not overlap and fit in the height", () => {
  const { boxes, bands } = sankey(paths, 320, 8);
  for (const c of [0, 1, 2]) {
    const mine = boxes.filter((b) => b.column === c);
    assert.ok(mine.length <= 8);
    mine.forEach((b, i) => {
      assert.ok(b.y >= -0.01 && b.y + b.height <= 320.01);
      // The names, in the middle of their boxes, have a line each.
      if (i) assert.ok(b.y + b.height / 2 - mine[i - 1].y - mine[i - 1].height / 2 >= 17.9);
    });
  }
  assert.equal(boxes.find((b) => b.column === 0 && b.name === others).rest, 55);
  const sum = (c) => bands.filter((b) => b.column === c).reduce((n, b) => n + b.value, 0);
  assert.ok(Math.abs(sum(0) - sum(1)) < 1e-6);
});

test("boxes of about the same size keep their places", () => {
  const first = sankey([p("a", "x", "NL", 100), p("b", "y", "NL", 95)], 300, 8);
  assert.deepEqual(first.order[0], ["a", "b"]);
  assert.deepEqual(sankey([p("a", "x", "NL", 95), p("b", "y", "NL", 100)], 300, 8, first.order).order[0], ["a", "b"]);
  assert.deepEqual(sankey([p("a", "x", "NL", 20), p("b", "y", "NL", 100)], 300, 8, first.order).order[0], ["b", "a"]);
});

test("without traffic there is nothing to draw", () => assert.deepEqual(sankey([], 300, 8).boxes, []));
