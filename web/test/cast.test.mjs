import assert from "node:assert/strict";
import { test } from "node:test";
import { reader, shorten } from "../src/cast.ts";

test("a recording that comes in pieces", () => {
  let cast;
  const marks = [];
  const take = reader((c) => (cast = c), (m) => marks.push(m));
  const text = '{"version":2,"width":120,"height":30}\n[0.5,"o","a\\u001b[0m"]\n[1,"i","secret"]\n[2,"r","100x20"]\nbroken\n[30,"o","b"]\n[31,"o';
  for (const c of text) take(c);
  assert.equal(cast.columns, 120);
  assert.deepEqual(marks, [{ at: 0.5, text: "a\u001b[0m" }, { at: 2, size: [100, 20] }, { at: 30, text: "b" }]);
  assert.deepEqual(shorten(marks, 2).map((m) => m.at), [0.5, 2, 4]);
});
