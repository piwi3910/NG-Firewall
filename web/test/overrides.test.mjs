import assert from "node:assert/strict";
import { test } from "node:test";
import { fromText, indicator, toCsv } from "../src/overrides.ts";

test("indicators are recognised in the ways that lists write them", () => {
  for (const [text, want] of Object.entries({ "198.51.100.7": "198.51.100.7", "198.51.100[.]7": "198.51.100.7", "198.51.100.0/24": "198.51.100.0/24", "198.51.100.1-198.51.100.9": "198.51.100.1-198.51.100.9",
    "2001:db8::/32": "2001:db8::/32", "||Ads.Example^": "ads.example", "*.ads.example": "ads.example", "my-site.example.": "my-site.example", "198.51.100.999": undefined, "198.51.100.0/33": undefined, nothing: undefined, "http://x.example/": undefined, "": undefined }))
    assert.equal(indicator(text), want, text);
});

test("a plain list and a hosts file", () => {
  const { list, skipped } = fromText("# a remark\n198.51.100.7 # office\n\n0.0.0.0 ads.example\n198.51.100.7\nwhat is this\n", "block");
  assert.deepEqual(list, [{ value: "198.51.100.7", action: "block", reason: "office" }, { value: "ads.example", action: "block" }]);
  assert.deepEqual(skipped, ["what is this"]);
});

test("what was exported can be imported", () => {
  const list = [
    { value: "198.51.100.7", action: "allow", lists: ["drop", "attackers"], reason: '=Our "office", 2nd floor', until: "2027-03-01T10:00:00.000Z", by: "ann", added: "2027-01-02T10:00:00.000Z" },
    { value: "evil.example", action: "block" },
  ];
  const text = toCsv(list);
  assert.ok(!/(^|,)"=/m.test(text));
  assert.deepEqual(fromText(text, "allow"), { list, skipped: [] });
});
