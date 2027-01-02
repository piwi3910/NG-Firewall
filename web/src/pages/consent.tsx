import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { type Config, home, take, useAction, useSession } from "../api";
import { type Field, Input, type Item, useNaming } from "../form";
import { Lines } from "../lines";
import { Button, Notice, PageHead } from "../ui";
import { careful, limits, limitsOf, useApi } from "./apikeys";
import { texts } from "../texts/apikeys";

export const consentPage = "/oauth/authorize";
const kept = "consent";

/** A sign-in through an outside service leads back to the start page. This brings the browser back here. */
export const keepConsent = () => location.pathname === consentPage && sessionStorage.setItem(kept, location.search);
export function backToConsent() {
  const search = sessionStorage.getItem(kept);
  if (!search) return false;
  sessionStorage.removeItem(kept);
  if (location.pathname === consentPage) return false;
  location.replace(consentPage + search);
  return true;
}

/** An AI agent asks for access to the MCP server with OAuth, and the signed-in user decides. */
export function Consent() {
  const asked = new URLSearchParams(location.search);
  const get = (k: string) => asked.get(k) ?? undefined;
  const [clientId, redirectUri, codeChallenge] = [get("client_id") ?? "", get("redirect_uri") ?? "", get("code_challenge") ?? ""];
  const user = useSession().data?.username;
  const sections = useApi().data?.sections ?? [];
  const config = useQuery({ queryKey: ["config", "consent"], queryFn: () => take(home.GET("/config/running")), retry: false }).data ?? ({} as Config);
  const who = useQuery({ queryKey: ["authorization", clientId, redirectUri], queryFn: () => take(home.GET("/authorizations", { params: { query: { clientId, redirectUri } } })), retry: false });
  const [item, setItem] = useState<Item>({ ...careful, name: "" });
  const allow = useAction(() =>
    take(home.POST("/authorizations", { body: { clientId, redirectUri, codeChallenge, state: get("state"), resource: get("resource"), name: name.trim(), days: (item.days as number | undefined) || undefined, ...limitsOf(item) } })),
  );
  const naming = useNaming({ of: "users.tokens", config });
  const client = who.data?.name ?? "agent";
  const name = naming.name({ ...item, client });
  const fields: Field[] = [{ key: "name", label: "API key name", help: texts.consentName }, ...limits(sections)];
  const input = (f: Field, item: Item) => <Input key={f.key} field={f} item={item} config={config} onChange={(v) => setItem((i) => ({ ...i, [f.key]: v }))} />;
  const wrong = get("response_type") !== "code" ? "The client has to ask for a code" : get("code_challenge_method") !== "S256" || !codeChallenge ? "The client has to use PKCE with S256" : who.error?.message;
  const c = who.data;
  const deny = () => {
    const to = new URL(redirectUri); // the firewall checked it, or there would be no client
    to.searchParams.set("error", "access_denied");
    const state = get("state");
    if (state) to.searchParams.set("state", state);
    to.searchParams.set("iss", get("resource") ? new URL(get("resource")!).origin : location.origin);
    location.assign(to);
  };
  return (
    <main className="mx-auto max-w-4xl space-y-4 p-5 md:p-8">
      <PageHead title={c ? `Allow ${c.name} to use this firewall?` : "MCP access"} />
      <p className="text-sm text-soft">Signed in as {user}</p>
      {wrong ? (
        <Notice tone="bad">{wrong}</Notice>
      ) : !c ? null : (
        <form
          className="az-card @container space-y-4 p-5"
          onSubmit={(e) => {
            e.preventDefault();
            allow.mutate(undefined, { onSuccess: (r) => location.assign(r.redirect) });
          }}
        >
          {allow.error && <Notice tone="bad">{allow.error.message}</Notice>}
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="text-soft">Identity</dt>
            <dd>{c.verified ? <>Verified by <code>{c.host}</code></> : "Not verified. Anyone can register under this name"}</dd>
            <dt className="text-soft">Redirects to</dt>
            <dd><code>{c.redirectHost}</code>{c.local && ", a program on this computer"}</dd>
          </dl>
          <Notice tone="warn">Continue only if you just started this from {c.name} yourself.</Notice>
          <Lines fields={fields}>{(f) => (f.key === "name" ? naming.wrap(f, { ...item, client }, input) : input(f, item))}</Lines>
          <div className="flex justify-end gap-2 border-t border-line pt-4">
            <Button onClick={deny}>Deny</Button>
            <Button look="main" type="submit" disabled={allow.isPending}>Allow</Button>
          </div>
        </form>
      )}
    </main>
  );
}
