import assert from "node:assert/strict";
import { test } from "node:test";
import { begun, fitted, held, notched, scrolled, zoomed } from "../src/pan.ts";

const view = { width: 1000, height: 600 };

test("zooming keeps the point under the pointer", () => {
  const p = { x: -100, y: 40, zoom: 1 };
  const at = { x: 300, y: 200 };
  const q = zoomed(p, at, 1.5);
  assert.equal(q.zoom, 1.5);
  assert.equal((at.x - q.x) / q.zoom, (at.x - p.x) / p.zoom);
  assert.equal((at.y - q.y) / q.zoom, (at.y - p.y) / p.zoom);
  assert.equal(zoomed(p, at, 100).zoom, 2);
  assert.equal(zoomed(p, at, 0.001).zoom, 0.25);
  // A very large map that was fitted does not jump when it is made smaller.
  assert.equal(zoomed({ x: 0, y: 0, zoom: 0.1 }, at, 0.8).zoom, 0.1);
});

test("a part of the map always stays in the window", () => {
  const sheet = { width: 2000, height: 900 };
  assert.deepEqual(held({ x: 5000, y: -5000, zoom: 1 }, sheet, view), { x: 880, y: -780, zoom: 1 });
  assert.deepEqual(held({ x: 10, y: 20, zoom: 1 }, sheet, view), { x: 10, y: 20, zoom: 1 });
});

test("scrolling stops at the edges, and leaves the rest to the page", () => {
  const sheet = { width: 2000, height: 900 };
  assert.equal(scrolled({ x: 16, y: 16, zoom: 1 }, 0, 100, sheet, view).y, -84);
  assert.equal(scrolled({ x: 16, y: -300, zoom: 1 }, 0, 100, sheet, view).y, -316);
  assert.equal(scrolled({ x: 16, y: -316, zoom: 1 }, 0, 100, sheet, view).y, -316);
  assert.equal(scrolled({ x: 16, y: 16, zoom: 1 }, 0, -100, sheet, view).y, 16);
  // Dragged further away by hand.
  assert.equal(scrolled({ x: 16, y: 200, zoom: 1 }, 0, -100, sheet, view).y, 200);
});

test("the map begins whole, or at a size that can be read", () => {
  const small = { width: 500, height: 200 };
  assert.deepEqual(begun(small, view, 100), { x: 250, y: 200, zoom: 1 });
  const large = { width: 4000, height: 3000 };
  const b = begun(large, view, 1500);
  assert.deepEqual([b.x, b.zoom], [16, 0.8]);
  assert.equal(b.y + 1500 * b.zoom, 300);
  const all = fitted(large, view);
  assert.ok(all.x >= 16 && all.y >= 15.9 && all.y + 3000 * all.zoom <= 584.1);
});

test("a mouse wheel is told from a trackpad", () => {
  assert.equal(notched({ deltaX: 0, deltaMode: 0, wheelDeltaY: -120 }), true);
  assert.equal(notched({ deltaX: 0, deltaMode: 1 }), true);
  assert.equal(notched({ deltaX: 0, deltaMode: 0, wheelDeltaY: -9 }), false);
  assert.equal(notched({ deltaX: 2, deltaMode: 0, wheelDeltaY: 0 }), false);
});
