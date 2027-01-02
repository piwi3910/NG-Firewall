import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { client, type Config, take, useDraft, useEdit, useRights } from "./api";
import { Editor, type Field, type Item } from "./form";
import type { components } from "./schema";
import { texts } from "./texts/threatcenter";
import { Cell, Notice, Panel, Switch, Table, Tag } from "./ui";

export type Feed = components["schemas"]["ThreatFeed"];
type Source = NonNullable<NonNullable<Config["ips"]>["sources"]>[number];

/** The ready-made lists and signatures that the firewall knows. */
export const useFeeds = () => useQuery({ queryKey: ["threat-feeds"], queryFn: () => take(client.GET("/threat-feeds")), staleTime: Number.POSITIVE_INFINITY });

/** What an empty list of sources stands for. */
const standard = "emerging-threats";

const own = (c: Config, feed: string) => c.addresses.filter((a) => a.type === "feed" && a.catalog === feed);
const isSource = (s: Source, feed: string) => s.catalog === feed || (feed === standard && !s.catalog && s.name === standard);

export function usesFeed(c: Config, f: Feed) {
  if (f.kind === "signatures") return c.ips?.sources?.length ? c.ips.sources.some((s) => !s.disabled && isSource(s, f.name)) : f.name === standard;
  return own(c, f.name).some((a) => c.threatBlocking?.lists?.includes(a.name));
}

const free = (name: string, taken: string[]) => {
  let s = name;
  for (let n = 2; taken.includes(s); n++) s = `${name}-${n}`;
  return s;
};

/** Turns a ready-made list on or off, with the address object or source that it needs. */
export function toggleFeed(c: Config, f: Feed, on: boolean, access: Item = {}) {
  const extra = Object.fromEntries(Object.entries(access).filter(([, v]) => v));
  if (f.kind === "signatures") {
    c.ips ??= { blockSeverity: "major", onFailure: "allow" };
    const ips = c.ips;
    // An empty list means the standard one. Once there are others it has to be named.
    const l: Source[] = ips.sources?.length ? ips.sources : [{ name: standard, catalog: standard, url: "" }];
    const old = l.find((s) => isSource(s, f.name));
    if (on) {
      if (old) {
        delete old.disabled;
        Object.assign(old, extra);
      } else l.push({ name: free(f.name, l.map((s) => s.name)), catalog: f.name as Source["catalog"], url: "", ...extra });
    }
    // One with a key stays, so nobody has to look for the key again.
    ips.sources = on ? l : old?.key ? l.map((s) => (s === old ? { ...s, disabled: true } : s)) : l.filter((s) => s !== old);
    return;
  }
  c.threatBlocking ??= {};
  const t = c.threatBlocking;
  const objects = own(c, f.name);
  if (!on) {
    t.lists = (t.lists ?? []).filter((l) => !objects.some((a) => a.name === l));
    if (t.lists.length === 0) t.enabled = false;
    return;
  }
  const object: Config["addresses"][number] = objects[0] ?? { name: free(f.name, c.addresses.map((a) => a.name)), type: "feed", catalog: f.name as NonNullable<Config["addresses"][number]["catalog"]> };
  if (!objects[0]) c.addresses.push(object);
  Object.assign(object, extra);
  t.lists = [...new Set([...(t.lists ?? []), object.name])];
  t.enabled = true;
  // Where the firewall hides inside addresses is where the internet is.
  if (!t.zones?.length) t.zones = [...new Set((c.standards ?? []).filter((s) => !s.disabled && s.sender).map((s) => s.to))];
}

const inputs: Record<"url" | "username" | "key", Field> = {
  url: { key: "url", label: "Integration URL", placeholder: "https://", help: texts.url },
  username: { key: "username", label: "User name", help: texts.username },
  key: { key: "key", label: "Key", type: "password", help: texts.key },
};

const prices = { free: undefined, account: "free account", paid: "subscription" } as const;

/** The ready-made lists, to turn on and off. */
export function Catalogue({ title, kind, fresh }: { title: string; kind?: Feed["kind"]; /** Only those that were never turned on, because the page lists the others itself. */ fresh?: boolean }) {
  const feeds = useFeeds();
  const config = useDraft().data?.config;
  const edit = useEdit();
  const { operate } = useRights();
  const [asking, setAsking] = useState<Feed>();
  if (!config) return null;
  const has = (f: Feed) => (f.kind === "signatures" ? config.ips?.sources?.find((s) => isSource(s, f.name)) : own(config, f.name)[0]);
  const shown = (feeds.data ?? []).filter((f) => (!kind || f.kind === kind) && !(fresh && has(f)));
  return (
    <Panel title={title} about={texts.catalogue}>
      {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
      <Table head={kind ? ["On", "Source", "Terms"] : ["On", "Source", "For", "Terms"]} empty={feeds.error?.message ?? (feeds.data ? "All predefined feeds are in the list above." : "Loading…")}>
        {shown.map((f) => {
          const on = usesFeed(config, f);
          return (
            <tr key={f.name}>
              <Cell className="w-0">
                <Switch label={`Use ${f.title}`} on={on} disabled={!operate || edit.isPending} onClick={() => (!on && f.needs?.length && !has(f)?.key ? setAsking(f) : edit.mutate((c) => toggleFeed(c, f, !on)))} />
              </Cell>
              <Cell>
                <span className="flex flex-wrap items-center gap-2 font-medium">
                  {f.title} {f.advised && <Tag tone="good">recommended</Tag>} {prices[f.price] && <Tag>{prices[f.price]}</Tag>} {f.notCommercial && <Tag tone="warn">non-commercial</Tag>}
                </span>
                <p className="mt-1 max-w-xl text-sm text-soft">{f.description}</p>
              </Cell>
              {!kind && <Cell className="text-sm">{f.kind === "signatures" ? "Intrusion prevention" : "Threat blocking"}</Cell>}
              <Cell className="text-xs text-soft">
                <p className="max-w-xs">{f.credit}</p>
                <span className="flex gap-3">
                  <a href={f.terms} target="_blank" rel="noreferrer" className="text-link">
                    Terms of use
                  </a>
                  {f.keyPage && (
                    <a href={f.keyPage} target="_blank" rel="noreferrer" className="text-link">
                      Get a key
                    </a>
                  )}
                  {f.needs && has(f) && operate && (
                    <button type="button" className="text-link" onClick={() => setAsking(f)}>
                      Change key
                    </button>
                  )}
                </span>
              </Cell>
            </tr>
          );
        })}
      </Table>
      {asking && (
        <Editor title={asking.title} fields={(asking.needs ?? []).map((n) => inputs[n])} initial={{ ...(has(asking) as Item | undefined) }} config={config} onClose={() => setAsking(undefined)}
          onSave={(i) => edit.mutateAsync((c) => toggleFeed(c, asking, true, Object.fromEntries((asking.needs ?? []).map((n) => [n, i[n]]))))}>
          {asking.keyPage && (
            <p className="text-sm text-soft">
              The key is on{" "}
              <a href={asking.keyPage} target="_blank" rel="noreferrer" className="text-link">
                {new URL(asking.keyPage).host}
              </a>
              . {asking.notCommercial && "Free accounts are only for non-commercial use."}
            </p>
          )}
        </Editor>
      )}
    </Panel>
  );
}
