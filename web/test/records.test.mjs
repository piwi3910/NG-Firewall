import assert from "node:assert/strict";
import { test } from "node:test";
import { readRecord, writeRecord } from "../src/records.ts";

const zone = "example.com";

test("a record that is opened and saved stays the same", () => {
  for (const line of [
    "www.example.com. 60 CNAME mail.branch.example.com.", // two words inside the zone
    "www.example.com. 60 CNAME mail.example.com.",
    "www.example.com. 60 CNAME mail.other.example.",
    "example.com. 60 MX 10 mail.branch.example.com.",
    "example.com. 60 MX 0 .",
    "_sip._tcp.example.com. 60 SRV 10 5 5060 sip.branch.example.com.",
    "sub.example.com. 60 NS example.com.",
    'example.com. 60 TXT "v=spf1 -all"',
    "a.b.example.com. 60 A 192.0.2.1",
  ])
    assert.equal(writeRecord(readRecord(line, zone), zone, 3600), line);
});

test("a typed target is in the zone, unless it has a dot", () => {
  const to = (data) => writeRecord({ name: "www", type: "CNAME", data }, zone, 3600);
  assert.equal(to("mail"), "www.example.com. 3600 CNAME mail.example.com.");
  assert.equal(to("mail.other.example"), "www.example.com. 3600 CNAME mail.other.example.");
  assert.equal(to("mail.branch.example.com"), "www.example.com. 3600 CNAME mail.branch.example.com.");
});
