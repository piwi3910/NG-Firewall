import assert from "node:assert/strict";
import { test } from "node:test";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createElement } from "react";
import { renderToString } from "react-dom/server";
import { createServer } from "vite";

// Before signing in, the firewall refuses everything else. Such an answer
// starts the page again, and what somebody typed is gone (version 0.2.12).
const open = ["setup", "sign-in"];

test("the sign-in page asks only for what needs no sign-in", async (t) => {
  const store = { getItem: () => null, setItem() {}, removeItem() {} };
  const location = new URL("https://192.168.1.1/");
  Object.assign(globalThis, { window: globalThis, location, localStorage: store, sessionStorage: store });
  const vite = await createServer({ root: new URL("..", import.meta.url).pathname, server: { middlewareMode: true, ws: false, watch: null }, optimizeDeps: { noDiscovery: true }, appType: "custom", logLevel: "error" });
  t.after(() => vite.close());
  const { SignIn } = await vite.ssrLoadModule("/src/pages/signin.tsx");
  for (const required of [false, true]) {
    const client = new QueryClient();
    client.setQueryData(["setup"], { required });
    const html = renderToString(createElement(QueryClientProvider, { client }, createElement(SignIn)));
    assert.match(html, required ? /Setup code/ : /User name/);
    const asked = client.getQueryCache().getAll().filter((q) => q.options.enabled !== false).map((q) => q.queryKey[0]);
    assert.deepEqual(asked.filter((k) => !open.includes(k)), [], "these need a sign-in");
    client.clear();
  }
});
