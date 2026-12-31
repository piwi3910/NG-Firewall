import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { Link } from "react-router";
import { client, take, useDraft, useStatus } from "../api";
import { Feature, turn } from "../feature";
import { choices, type Field } from "../form";
import { scope } from "../scope";
import { Notice, PageHead, Panel, Tag } from "../ui";
import { Section } from "./system";

const settings: Field[] = [
  { key: "intercept", label: "Also answer devices that ask another DNS server", type: "check", help: "This does not catch encrypted DNS" },
  {
    key: "answer",
    label: "Answer for a blocked name",
    type: "choice",
    none: "An address that leads nowhere",
    options: () => [
      { value: "no-such-name", label: "The name does not exist" },
      { value: "refused", label: "Refuse to answer" },
    ],
  },
  { key: "acceptTerms", label: "Accept lists that are only free for non-commercial use", type: "check", help: "Some categories need it" },
];

const kinds: Record<string, string> = {
  malware: "Malware",
  phishing: "Phishing",
  "ads-tracking": "Advertising and tracking",
  adult: "Adult",
  gambling: "Gambling",
  social: "Social media",
  "crypto-mining": "Crypto mining",
  piracy: "Piracy",
  drugs: "Drugs",
  "fake-news": "Fake news",
  dating: "Dating",
  games: "Games",
};

// For other firewalls, whose screens cannot be shown here.
const rules: Field[] = [
  {
    key: "categories",
    label: "Categories",
    type: "items",
    fresh: { for: "everyone" },
    fields: [
      { key: "name", label: "Kind of sites", type: "choice", options: () => Object.entries(kinds).map(([value, label]) => ({ value, label })) },
      {
        key: "for",
        label: "Block for",
        type: "choice",
        options: () => [
          { value: "everyone", label: "Everyone" },
          { value: "groups", label: "Groups that name it" },
        ],
      },
    ],
  },
  {
    key: "lists",
    label: "Your own lists",
    type: "items",
    fresh: { kind: "block" },
    fields: [
      { key: "name", label: "Name" },
      {
        key: "kind",
        label: "Names in it",
        type: "choice",
        options: () => [
          { value: "block", label: "Block" },
          { value: "allow", label: "Allow" },
        ],
      },
      { key: "url", label: "Web address" },
    ],
  },
  { key: "allow", label: "Never block", type: "list", placeholder: "example.com" },
];

const safeSearch: Field[] = [
  { key: "safeSearch.google", label: "Google without explicit results", type: "check" },
  { key: "safeSearch.bing", label: "Bing without explicit results", type: "check" },
  { key: "safeSearch.duckduckgo", label: "DuckDuckGo without explicit results", type: "check" },
  {
    key: "safeSearch.youtube",
    label: "YouTube",
    type: "choice",
    none: "No restriction",
    options: () => [
      { value: "moderate", label: "Moderate restriction" },
      { value: "strict", label: "Strict restriction" },
    ],
  },
];

const more: Field[] = [
  ...safeSearch,
  {
    key: "groups",
    label: "Groups of devices",
    type: "items",
    fresh: { name: "" },
    help: "Only the categories and lists of the group count for its devices",
    fields: [
      { key: "name", label: "Name" },
      { key: "networks", label: "Addresses and networks", type: "list" },
      { key: "categories", label: "Block categories", type: "list", only: true, options: () => Object.entries(kinds).map(([value, label]) => ({ value, label })) },
      { key: "lists", label: "Your own lists", type: "list" },
      { key: "allow", label: "Never block", type: "list" },
      ...safeSearch,
    ],
  },
  {
    key: "rewrites",
    label: "Names that get another answer",
    type: "items",
    fresh: { type: "A", domain: "", value: "" },
    fields: [
      { key: "name", label: "Name of this entry" },
      { key: "domain", label: "Name to answer" },
      { key: "type", label: "Kind of answer", type: "choice", options: choices("A", "AAAA", "CNAME") },
      { key: "value", label: "Address or other name" },
      { key: "group", label: "Only for this group" },
    ],
  },
];

// The screens of Nexora that make sense here. The rest is set by the firewall.
const screens = "dashboard,query-log,filtering,filter-categories,policies,rewrites";

export function DnsFilter() {
  const draft = useDraft();
  const cache = useQueryClient();
  const version = useStatus().data?.version.version;
  const live = useQuery({ queryKey: ["dns-filter"], queryFn: () => take(client.GET("/status/dns-filter")), refetchInterval: 3000, enabled: scope.kind !== "shared" });
  try {
    localStorage.setItem("nexora-screens", screens);
  } catch {
    // It shows all its screens then.
  }
  // A change in the screens is a new version of the configuration.
  useEffect(() => {
    void cache.invalidateQueries({ queryKey: ["draft"] });
    void cache.invalidateQueries({ queryKey: ["history"] });
  }, [cache, version]);
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const s = live.data;
  const { config } = draft.data;
  const on = Boolean(config.dnsFilter?.enabled);
  const asking = config.zones.filter((z) => z.access?.includes("dns")).map((z) => z.name);
  const chosen = Boolean(config.dnsFilter?.categories?.length || config.dnsFilter?.lists?.length);
  return (
    <>
      <PageHead title="DNS filtering" about="Nexora blocks the names of advertising, malware and other sites you choose, for every device that asks this firewall. Like Pi-hole, but built in.">
        {scope.kind !== "shared" && s && <Tag tone={s.filtering ? "good" : s.enabled ? "warn" : "plain"}>{s.filtering ? "filtering" : s.enabled ? "not filtering" : "off"}</Tag>}
      </PageHead>
      <div className="mb-4 space-y-2 empty:hidden">
        {live.error && <Notice tone="bad">{live.error.message}</Notice>}
        {s?.error && <Notice tone="bad">{s.error}</Notice>}
        {s?.enabled && !s.filtering && !s.error && <Notice tone="warn">The filter is starting. Until then, devices get answers without it.</Notice>}
      </div>
      <Feature
        title="DNS filtering (Nexora)"
        part="dnsFilter"
        value={on ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: "The firewall answers every name. Nexora does not run and uses no memory." },
          { value: "on", label: "On", about: "Nexora starts and checks each name before the firewall answers. It blocks what you choose, and nothing until then." },
        ]}
        modules={["platform", "dns-filter"]}
        onChange={(c, v) => turn(c, "dnsFilter", v === "on")}
      >
        {!on ? (
          <p className="text-sm text-soft">
            Turn it on and commit. After one to two minutes the screens of Nexora appear on this page, for categories, lists, groups of devices and the questions they ask. It takes about 120 MB of memory, and Kubernetes 700 MB for all modules together.
          </p>
        ) : asking.length === 0 && scope.kind !== "shared" ? (
          <Notice tone="warn">
            No zone may ask this firewall for names, so nothing is filtered. Give a <Link to="/zones">zone</Link> dns access.
          </Notice>
        ) : (
          <>
            {!chosen && <Notice tone="warn">Nothing is blocked yet. {scope.kind !== "own" ? "Choose categories below." : s?.screens ? "Choose categories in the screens of Nexora below." : "The screens of Nexora appear below when it runs. Choose categories there."}</Notice>}
            {asking.length > 0 && <p className="text-sm text-soft">Filters for the zones {asking.join(", ")}, which may ask this firewall for names.</p>}
          </>
        )}
      </Feature>
      <Section part={{ key: "dnsFilter", title: "Settings", fields: settings }} config={config} />
      {scope.kind !== "own" && (
        <div className="mt-6">
          <Section part={{ key: "dnsFilter", title: "Lists and categories", fields: [...rules, ...more] }} config={config} look="plain" />
        </div>
      )}
      {scope.kind === "own" && s?.enabled && (
        <Panel title="Nexora: lists, categories and questions" className="mt-6">
          <p className="border-b border-line px-5 py-3 text-sm text-soft">A change here works at once, without a commit, and is saved as its own version.</p>
          {s.screens ? (
            <iframe src="/dns-filter/" title="Lists, categories and questions" className="block h-[max(40rem,calc(100dvh-12rem))] w-full" />
          ) : (
            <p className="px-5 py-12 text-center text-sm text-soft">Loading…</p>
          )}
        </Panel>
      )}
    </>
  );
}
