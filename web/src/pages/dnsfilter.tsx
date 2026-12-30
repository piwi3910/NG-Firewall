import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { client, take, useDraft, useStatus } from "../api";
import type { Field } from "../form";
import { Notice, PageHead, Panel, Tag } from "../ui";
import { Section } from "./system";

const settings: Field[] = [
  { key: "enabled", label: "Filter names", type: "check", help: "For the zones with dns access. While the filter is down, devices get answers without it" },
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

// The screens of Nexora that make sense here. The rest is set by the firewall.
const screens = "dashboard,query-log,filtering,filter-categories,policies,rewrites";

export function DnsFilter() {
  const draft = useDraft();
  const cache = useQueryClient();
  const version = useStatus().data?.version.version;
  const live = useQuery({ queryKey: ["dns-filter"], queryFn: () => take(client.GET("/status/dns-filter")), refetchInterval: 3000 });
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
  return (
    <>
      <PageHead title="DNS filtering" about="Blocks names of advertising, malware and other sites you choose, for every device that asks this firewall.">
        {s && <Tag tone={s.filtering ? "good" : s.enabled ? "warn" : "plain"}>{s.filtering ? "filtering" : s.enabled ? "not filtering" : "off"}</Tag>}
      </PageHead>
      <div className="mb-4 space-y-2 empty:hidden">
        {live.error && <Notice tone="bad">{live.error.message}</Notice>}
        {s?.error && <Notice tone="bad">{s.error}</Notice>}
        {s?.enabled && !s.filtering && !s.error && <Notice tone="warn">The filter is starting. Until then, devices get answers without it.</Notice>}
      </div>
      <Section part={{ key: "dnsFilter", title: "Settings", fields: settings }} config={draft.data.config} />
      {s?.enabled && (
        <Panel title="Lists, categories and questions" className="mt-6">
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
