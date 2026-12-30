import { ArrowLeft } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { home, take } from "./api";
import { enter, scope } from "./scope";
import { Button } from "./ui";

/** Status of this firewall as a server, whatever the pages work on. */
export const useServer = () => useQuery({ queryKey: ["server"], queryFn: () => take(home.GET("/status/central")), refetchInterval: 10000 });

const useShared = (on: boolean) =>
  useQuery({ queryKey: ["shared-names"], queryFn: async () => ((await take(home.GET("/config/draft"))).config.central?.shared ?? []).map((s) => s.name), refetchInterval: 10000, enabled: on });

/** Chooses what the pages work on. Only on a central server. */
export function ScopeChoice() {
  const server = useServer();
  const on = server.data?.role === "server";
  const shared = useShared(on);
  if (!on) return null;
  const value = scope.kind === "own" ? "own" : `${scope.kind} ${scope.name}`;
  const firewalls = server.data?.firewalls ?? [];
  const known = value === "own" || (scope.kind === "firewall" ? firewalls : (shared.data ?? []).map((name) => ({ name }))).some((x) => scope.kind !== "own" && x.name === scope.name);
  return (
    <select
      aria-label="Work on"
      className="field mt-5"
      value={value}
      onChange={(e) => {
        const [kind, name = ""] = e.target.value.split(" ");
        enter(kind === "own" ? { kind } : { kind: kind as "firewall" | "shared", name });
      }}
    >
      <option value="own">This firewall</option>
      {!known && scope.kind !== "own" && <option value={value}>{scope.name}</option>}
      {firewalls.length > 0 && (
        <optgroup label="Firewalls">
          {firewalls.map((f) => (
            <option key={f.name} value={`firewall ${f.name}`}>
              {f.name}
              {f.connected ? "" : " (offline)"}
            </option>
          ))}
        </optgroup>
      )}
      {!!shared.data?.length && (
        <optgroup label="Shared configurations">
          {shared.data.map((name) => (
            <option key={name} value={`shared ${name}`}>
              {name}
            </option>
          ))}
        </optgroup>
      )}
    </select>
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
