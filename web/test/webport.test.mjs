import assert from "node:assert/strict";
import { test } from "node:test";
import { moved, webOrigin } from "../src/webport.ts";

test("addresses of the web interface have its port", () => {
  assert.equal(webOrigin("192.0.2.1"), "https://192.0.2.1:4443");
  assert.equal(webOrigin("2001:db8::1", 8000), "https://[2001:db8::1]:8000");
  assert.equal(webOrigin("fw.example.com", 443), "https://fw.example.com");
});

test("the browser follows the web interface to another port", () => {
  const at = { hostname: "192.0.2.1", port: "4443", pathname: "/system", search: "?a=1" };
  assert.equal(moved(at, 4443, 5000), "https://192.0.2.1:5000/system?a=1");
  assert.equal(moved({ ...at, port: "" }, 443, 4443), "https://192.0.2.1:4443/system?a=1");
  assert.equal(moved(at, 4443, 4443), undefined);
  assert.equal(moved({ ...at, port: "18443" }, 4443, 5000), undefined); // through a tunnel
});
