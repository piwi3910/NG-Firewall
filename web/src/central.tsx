import { ArrowLeft } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { home, samePath, take, useCentral, useWholeDraft } from "./api";
import { enter, scope } from "./scope";
import { Button, Notice } from "./ui";

/** Status of this firewall as a server, whatever the pages work on. */
export const useServer = (on = true) => useQuery({ queryKey: ["server"], queryFn: () => take(home.GET("/status/central")), refetchInterval: 10000, enabled: on });

/** The names of its shared configurations. */
export const useShared = (on: boolean) =>
  useQuery({ queryKey: ["shared-names"], queryFn: async () => ((await take(home.GET("/config/draft"))).config.central?.shared ?? []).map((s) => s.name), refetchInterval: 10000, enabled: on });

/** What the central server sets on the firewall that the pages show. */
export function useGlobal() {
  const { data } = useCentral();
  const on = scope.kind !== "shared";
  const own = (path: string[]) => data?.overridden?.find((o) => o.path.length === path.length && samePath(o.path, path))?.own;
  return { paths: on ? (data?.managed ?? []) : [], own };
}

/** Lists the settings in these parts that only the central server can change. Entries of lists say it themselves. */
export function Global({ of }: { of: string[] }) {
  const { paths, own } = useGlobal();
  const config = useWholeDraft().data?.config as Record<string, unknown> | undefined;
  const here = paths.filter((p) => of.includes(p[0] ?? "") && !Array.isArray(config?.[p[0] ?? ""]));
  if (!here.length) return null;
  return (
    <div className="mb-6">
      <Notice tone="info">
        <p>The central server sets this for several firewalls. It cannot be changed here:</p>
        <ul className="mt-1.5 space-y-1">
          {here.map((p) => (
            <li key={p.join("/")}>
              <span className="font-mono">{p.join(" › ")}</span>
              <Replaced own={own(p)} />
            </li>
          ))}
        </ul>
      </Notice>
    </div>
  );
}

/** What this firewall had itself in the place of a global setting. */
export function Replaced({ own }: { own?: string[] }) {
  if (!own?.length) return null;
  return (
    <details className="text-xs text-soft">
      <summary>replaces what this firewall had itself</summary>
      {own.map((c) => (
        <code key={c} className="block break-all">
          {c}
        </code>
      ))}
    </details>
  );
}

/** Says that the pages do not show this firewall. */
export function ScopeBanner() {
  if (scope.kind === "own") return null;
  return (
    <div role="status" className="flex flex-wrap items-center justify-between gap-3 border-b border-line bg-raised px-5 py-2.5 md:px-9">
      <p>
        {scope.kind === "firewall" ? (
          <>
            You are working on the firewall <strong>{scope.name}</strong>.
          </>
        ) : (
          <>
            You are working on the shared configuration <strong>{scope.name}</strong>. What you leave empty stays as it is on each firewall.
          </>
        )}
      </p>
      <Button onClick={() => enter({ kind: "own" }, "/central")}>
        <ArrowLeft size={16} /> Back to the central server
      </Button>
    </div>
  );
}
