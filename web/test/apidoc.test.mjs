import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { test } from "node:test";
import { address, curl, example, inside, matches, operations, typeOf } from "../src/apidoc.ts";

const S = (name) => ({ $ref: `#/components/schemas/${name}` });
const doc = {
  info: { version: "1" },
  paths: {
    "/things/{name}": {
      put: {
        operationId: "putThing", summary: "Change a thing", tags: ["Things"], "x-roles": ["admin"],
        parameters: [{ name: "name", in: "path", required: true }, { $ref: "#/components/parameters/Dry" }],
        requestBody: { required: true, content: { "application/json": { schema: S("Thing") } } },
        responses: { 200: { description: "Done", content: { "application/json": { schema: S("Thing") } } }, default: { $ref: "#/components/responses/Error" } },
      },
    },
    "/shell": { get: { operationId: "shell", summary: "Shell", security: [], responses: { 101: { description: "Open" } } } },
  },
  components: {
    parameters: { Dry: { name: "dry", in: "query" } },
    responses: { Error: { description: "It failed" } },
    schemas: {
      Thing: { type: "object", required: ["name", "size", "mode", "part", "on"], properties: { name: { type: "string" }, size: { type: "integer", minimum: 3 }, mode: { type: "string", enum: ["fast", "slow"] }, on: { type: "boolean", default: true }, part: S("Thing"), all: { type: "array", items: S("Thing") }, note: { type: "string" } } },
    },
  },
};
const [put, shell] = operations(doc);

test("operations have what the page shows", () => {
  assert.deepEqual([put.tag, put.roles, put.parameters[1].name, put.answers[1].description, put.open], ["Things", ["admin"], "dry", "It failed", false]);
  assert.deepEqual([shell.tag, shell.elsewhere, shell.open], ["Other", "socket", true]);
  assert.ok(matches(put, "thing PUT") && !matches(put, "thing delete"));
});

test("an example has what is required, and ends", () => {
  assert.deepEqual(example(doc, S("Thing")), { name: "", size: 3, mode: "fast", part: {}, on: true });
  assert.equal(typeOf(doc, doc.components.schemas.Thing.properties.all), "list of Thing");
  assert.ok(inside(doc, doc.components.schemas.Thing.properties.all).properties.name);
});

test("typed values go into the address safely", () => {
  assert.deepEqual(address(put, {}), { url: "/things/{name}", missing: ["name"] });
  assert.deepEqual(address(put, { name: "a/b?c", dry: "x&y" }), { url: "/things/a%2Fb%3Fc?dry=x%26y", missing: [] });
});

test("a shell reads the curl command as it was meant", () => {
  const body = `{"note":"it's $HOME \`id\`"}`;
  const said = execFileSync("sh", ["-c", `curl() { printf '%s\\n' "$@"; }\n${curl(put, "https://fw/a?b=1&c=2", body)}`], { encoding: "utf8", env: { KVGUARD_TOKEN: "t" } });
  assert.deepEqual(said.trim().split("\n"), ["-X", "PUT", "https://fw/a?b=1&c=2", "-H", "Authorization: Bearer t", "-H", "Content-Type: application/json", "-d", body]);
  assert.ok(!curl(shell, "https://fw/").includes("Authorization"));
});
