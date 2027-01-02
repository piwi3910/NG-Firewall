import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";
import ts from "typescript";
import { propose, suggested } from "../src/propose.ts";

// Wherever somebody enters a name, the firewall suggests one. These tests fail when a new
// list or form does not. Add the list to makers in src/propose.ts, or say here why the
// name is not ours to choose.

/** Lists without a suggestion of their own. */
const without = {
  "interfaces.wireguard.peers": "vpnPeers",
  "interfaces.ipsec.clients": "vpnPeers",
  "interfaces.openvpn.clients": "vpnPeers",
  "ruleSets.policies": "policies",
  "timeRanges.periods": "calendar.tsx numbers them, and nobody sees the name",
  "guestAccess.page.blocks": "portalpage.ts names them after their type, and nobody sees the name",
  "reverseProxies.routes.headers": "the name of an HTTP header",
  "reverseProxies.routes.query": "the name of a parameter",
  "reverseProxies.requestHeaders": "the name of an HTTP header",
  "reverseProxies.responseHeaders": "the name of an HTTP header",
  "containers.environment": "the program decides the name",
  "containers.companions.environment": "the program decides the name",
  "dns.domains": "a domain",
  "dnsFilter.categories": "a fixed list",
  "ips.categories": "a category of the signatures",
  "dnsFilter.options": "a fixed list",
  "dnsFilter.hosted": "a domain, or one of dnsFilter.views, keys, rpz and catalogs",
  "dnsAccounts.settings": "the provider decides the name",
};
/** Names in lists of a form that are not ours to choose. file and the key of the list. */
const given = {
  "pages/ips.tsx categories": "a category of the signatures",
  "pages/modules.tsx environment": "the program decides the name",
  "pages/dns.tsx domains": "a domain",
  "website.tsx headers": "the name of an HTTP header",
  "website.tsx query": "the name of a parameter",
  "website.tsx requestHeaders": "the name of an HTTP header",
  "website.tsx responseHeaders": "the name of an HTTP header",
};
/** Files with a form of their own, where the name is in another form. */
const own = {
  "pages/access.tsx": "the fields are in the lists and the Editor, Input is for who signs in",
  "pages/central.tsx": "the shared configurations are in an Editor, Input is for what is published",
  "pages/radius.tsx": "the entries are in lists and an Editor, Input is for a test sign-in",
  "pages/telemetry.tsx": "the entries are in Editors, Input is for the settings",
  "pages/workloadbackup.tsx": "the name is a choice of what to restore",
};

test("each list with names has a suggestion", () => {
  const { load } = createRequire(import.meta.url)("js-yaml");
  const all = load(readFileSync(new URL("../../api/openapi.yaml", import.meta.url), "utf8")).components.schemas;
  const follow = (s) => (s?.$ref ? all[s.$ref.split("/").at(-1)] : s?.allOf ? follow(s.allOf[0]) : s);
  const found = [];
  const walk = (path, schema, above) => {
    if (!schema || above.includes(schema)) return;
    for (const [key, p] of Object.entries(schema.properties ?? {})) {
      const s = follow(p);
      if (p["x-legacy"] || !s) continue;
      if (s.type === "array" && p["x-cli-key"] === "name") found.push(path + key);
      walk(`${path}${key}.`, s.type === "array" ? follow(s.items) : s, [...above, schema]);
    }
  };
  walk("", all.Config, []);
  assert.ok(found.includes("policies") && found.includes("serverPools.servers"), "the test finds no lists");
  // VRFs have the same routing as the firewall itself.
  assert.deepEqual(found.filter((l) => !suggested.includes(l) && !without[l]), []);
});

test("while nothing is chosen, there is a name too", () => {
  const exceptions = ["interfaces", "aiGateway.models", "dns.encryptedForwarders", "dnsFilter.rpz", "dnsFilter.catalogs"];
  assert.deepEqual(suggested.filter((l) => !exceptions.includes(l) && !propose(l, {}, {})), []);
});

test("each form with a name has a suggestion", () => {
  const src = new URL("../src/", import.meta.url);
  const wrong = [];
  for (const file of readdirSync(src, { recursive: true }).filter((f) => f.endsWith(".tsx"))) {
    const text = readFileSync(new URL(file, src), "utf8");
    const tree = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
    const consts = new Map();
    const at = (node) => `${file}:${tree.getLineAndCharacterOfPosition(node.getStart()).line + 1}`;
    const prop = (o, key) => o.properties.find((p) => p.name?.getText() === key)?.initializer;
    const bare = (n) => (n && (ts.isAsExpression(n) || ts.isSatisfiesExpression(n) || ts.isParenthesizedExpression(n)) ? bare(n.expression) : n && ts.isIdentifier(n) ? bare(consts.get(n.text)) : n);
    const value = (n) => (bare(n) && ts.isStringLiteralLike(bare(n)) ? bare(n).text : undefined);
    const collect = (n) => {
      if (ts.isVariableDeclaration(n) && n.initializer && ts.isIdentifier(n.name) && !consts.has(n.name.text)) consts.set(n.name.text, n.initializer);
      ts.forEachChild(n, collect);
    };
    collect(tree);
    let names = false; // a field for a name
    const visit = (n) => {
      if (ts.isObjectLiteralExpression(n)) {
        if (value(prop(n, "key")) === "name" && prop(n, "label")) names = true;
        const fields = bare(prop(n, "fields"));
        if (value(prop(n, "type")) === "items" && fields && ts.isArrayLiteralExpression(fields)) {
          const named = fields.elements.map(bare).some((e) => e && ts.isObjectLiteralExpression(e) && value(prop(e, "key")) === "name");
          if (named && !prop(n, "of") && !given[`${file} ${value(prop(n, "key"))}`]) wrong.push(`${at(n)}: the entries of ${value(prop(n, "key"))} need of`);
          const of = value(prop(n, "of"));
          if (of && !suggested.includes(of)) wrong.push(`${at(n)}: ${of} is not in makers`);
        }
      }
      if (ts.isJsxOpeningLikeElement(n)) {
        const attribute = (k) => n.attributes.properties.find((p) => p.name?.getText() === k)?.initializer;
        const text = (a) => (a && ts.isStringLiteral(a) ? a.text : undefined);
        if (n.tagName.getText() === "Editor") {
          const key = attribute("keyField");
          if (key && !attribute("of") && (text(key) === "name" || /"name"/.test(key.getText()))) wrong.push(`${at(n)}: this Editor needs of`);
          const of = text(attribute("of"));
          if (of && !suggested.includes(of)) wrong.push(`${at(n)}: ${of} is not in makers`);
        }
        // An input of its own.
        if (n.tagName.getText() === "input" && /\bsetName\(/.test(attribute("onChange")?.getText() ?? "") && !/\bpropose\(|useNaming\(|useState\(`/.test(tree.text)) wrong.push(`${at(n)}: this name needs propose()`);
      }
      ts.forEachChild(n, visit);
    };
    visit(tree);
    // A form that is neither an Editor nor the page of a list asks for the suggestion itself.
    if (names && /<Input\b/.test(text) && !/useNaming\(/.test(text) && !own[file]) wrong.push(`${file}: a form with Input and a name needs useNaming()`);
  }
  assert.deepEqual(wrong, []);
});
