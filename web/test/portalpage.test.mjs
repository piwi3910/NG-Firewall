import assert from "node:assert/strict";
import { test } from "node:test";
import { copy, drop, nearest, place, resize, resolve, seen, textOf, without, withBlocks, withText } from "../src/portalpage.ts";

const see = seen(false);
const text = (name, width) => ({ name, type: "text", ...(width && { width }) });
const says = (blocks) => blocks.map((b) => `${b.name}${b.width ?? ""}`).join(" ");
const page = [text("a"), text("b"), text("c")];

test("blocks go above, below and next to others", () => {
  assert.equal(says(place(page, page[2], "a", "above", see)), "c a b");
  assert.equal(says(place(page, page[0], "b", "below", see)), "b a c");
  const two = place(page, page[2], "a", "left", see);
  assert.equal(says(two), "c6 a6 b");
  assert.equal(says(place(two, two[2], "a", "right", see)), "c4 a4 b4");
  assert.equal(says(place(two, text("d"), "a", "above", see)), "d c6 a6 b"); // above the whole line
  assert.equal(says(place(two, two[0], "a", "right", see)), "a6 c6 b");
  assert.equal(says(place(two, two[0], "b", "below", see)), "a b c"); // the other one gets the line
  assert.equal(says(place([], text("d"), undefined, "below", see)), "d");
  assert.equal(says(place(page, page[0], "a", "above", see)), "a b c");
});

test("a full line takes no fifth block", () => {
  const four = ["a", "b", "c", "d"].map((n) => text(n, 3));
  assert.equal(says(place(four, text("e"), "b", "right", see)), "a3 b3 c3 d3 e");
});

test("widths", () => {
  const two = [text("a", 6), text("b", 6), text("c")];
  assert.equal(says(resize(two, "a", 4, see)), "a4 b8 c");
  assert.equal(says(without(resize(two, "a", 4, see), "a", see)), "b c");
  assert.equal(says(without([text("a", 4), text("b", 4)], "a", see)), "b4"); // it was not full
  assert.equal(nearest(0.52), 6);
});

test("blocks that are not shown now stay where they are", () => {
  const hidden = [text("a", 6), { ...text("x"), shown: "after" }, text("b", 6)];
  assert.equal(says(without(hidden, "a", see)), "x b");
});

test("what a method needs is always there", () => {
  const g = { methods: ["voucher", "terms"], terms: ["Be kind."], page: { blocks: [text("voucher")] } };
  assert.deepEqual(resolve(g).blocks.map((b) => b.type), ["text", "terms", "voucher", "accept"]);
  assert.equal(new Set(resolve(g).blocks.map((b) => b.name)).size, 4);
  const all = resolve({ methods: [] }).blocks.map((b) => b.type);
  assert.ok(all.includes("image") && !all.includes("user"));
  assert.deepEqual(withBlocks({ methods: ["terms"] }, [{ name: "u", type: "user" }]).methods, ["user"]);
});

test("text changes where it comes from", () => {
  const g = { methods: ["terms"], title: "Hotel" };
  const [title, other] = [{ name: "title", type: "heading" }, { name: "footer", type: "text", text: ["Old"] }];
  assert.deepEqual(textOf(g, title), ["Hotel"]);
  assert.equal(withText(g, title, ["Inn"]).title, "Inn");
  assert.deepEqual(resolve(withText(g, other, ["New"])).blocks.find((b) => b.name === "footer").text, ["New"]);
  assert.deepEqual(resolve(withText(g, title, ["Two", "lines"])).blocks.find((b) => b.name === "title").text, ["Two", "lines"]);
  assert.equal(copy([other], other).name, "text");
});

test("where a dropped block lands", () => {
  const boxes = [{ name: "a", x: 0, y: 0, w: 100, h: 40 }, { name: "b", x: 0, y: 50, w: 100, h: 40 }];
  const at = (x, y, phone = false) => { const d = drop(boxes, x, y, phone); return `${d.side} ${d.box.name}`; };
  assert.equal(at(50, 5), "above a");
  assert.equal(at(50, 300), "below b");
  assert.equal(at(5, 20), "left a");
  assert.equal(at(95, 70), "right b");
  assert.equal(at(5, 10, true), "above a");
  assert.equal(drop([], 1, 1, false), undefined);
});
