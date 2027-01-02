import { ArrowRight, Ban, CheckCheck, CircleCheck, Globe, Network, Shield } from "lucide-react";
import type { ReactNode } from "react";
import type { Config } from "./api";
import { Panel } from "./ui";

type Policy = Config["policies"][number];

/** Green and red come last, because they also mean allowed and blocked. */
const colours = ["text-part-2", "text-part-3", "text-part-4", "text-part-1", "text-part-5"];

/** A zone as people recognise it: always the same colour, and a globe for where source NAT goes out. */
export function ZoneName({ zone, config, children }: { zone: string; config: Config; /** What to call it, when that is not its name. */ children?: ReactNode }) {
  const at = config.zones.findIndex((z) => z.name === zone);
  const Icon = zone === "firewall" ? Shield : config.standards?.some((s) => s.to === zone && s.sender && s.sender.use !== "keep" && !s.disabled) ? Globe : Network;
  return (
    <span className="inline-flex min-w-0 items-center gap-1.5">
      <Icon size={14} aria-hidden className={`shrink-0 ${at < 0 ? "text-soft" : colours[at % colours.length]}`} />
      <span className="truncate">{children ?? (zone === "firewall" ? "this firewall" : zone)}</span>
    </span>
  );
}

/** From one zone to another. Without a name it is any zone. */
export const ZonePair = ({ from, to, config, other = "any zone" }: { from: string; to: string; config: Config; /** What an unknown goal is called. */ other?: string }) => (
  <>
    <ZoneName zone={from} config={config}>{from || "any zone"}</ZoneName>
    <ArrowRight size={14} aria-hidden className="shrink-0 text-soft" />
    <span className="sr-only"> to </span>
    <ZoneName zone={to} config={config}>{to ? undefined : other}</ZoneName>
  </>
);

const few = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });

/** What may pass between two zones, in one word or a few services. */
function passes(config: Config, policies: Policy[], access: string[]): { all: boolean; what: string } {
  const what = new Set<string>();
  let unnamed = false;
  let denied = false;
  for (const p of policies) {
    if (p.disabled) continue;
    if (p.action === "deny" || p.action === "reject") denied = true;
    const allows = p.action === "allow" ? [p] : p.action === "apply" ? (config.ruleSets?.find((s) => s.name === p.ruleSet)?.policies ?? []).filter((r) => !r.disabled && r.action === "allow") : [];
    for (const a of allows) {
      const names = [...(a.services ?? []), ...(a.apps ?? [])];
      const part = p.action === "apply" || [a.sources, a.destinations, a.users, a.tags, a.dscp, a.during].some((x) => x?.length) || !!a.sendTo;
      if (!names.length && !part && !denied) return { all: true, what: "everything" };
      if (!names.length) unnamed = true;
      for (const n of names) what.add(n);
    }
  }
  for (const a of access) what.add(a);
  return { all: false, what: [...what, ...(unnamed ? [what.size ? "more" : "some"] : [])].join(", ") };
}

/**
 * Who may reach whom, at a glance: a line for each zone where traffic comes
 * from, a column for each where it goes. A click shows only those policies.
 */
export function ZoneMap({ config, goal, hits, from, to, onPick }: { config: Config; /** Where the traffic of a policy goes. */ goal: (p: Policy) => string; /** How often a policy matched, if known. */ hits: (name: string) => number | undefined; from: string; to: string; onPick: (pair: { from: string; to: string }) => void }) {
  const zones = config.zones;
  const head = (zone: string, on: boolean, pick: () => void, label: string) => (
    <button type="button" aria-pressed={on} aria-label={label} title={label} className={`flex w-full min-w-0 items-center rounded-md px-2 py-1 text-sm font-medium ${on ? "bg-hover text-ink" : "text-ink-2 hover:bg-hover hover:text-ink"}`} onClick={pick}>
      <ZoneName zone={zone} config={config} />
    </button>
  );
  return (
    <Panel className="mb-3">
      <div className="max-h-96 overflow-auto p-2">
        <table aria-label="What may pass between zones" className="w-full table-fixed border-separate border-spacing-1" style={{ minWidth: `${(zones.length + 2) * 7.5}rem` }}>
          <thead>
            <tr>
              <th className="w-36 px-2 text-left text-xs font-normal text-soft">From ↓ to →</th>
              {[...zones.map((z) => z.name), "firewall"].map((b) => (
                <th key={b} className="text-left">{head(b, to === b && !from, () => onPick({ from: "", to: to === b && !from ? "" : b }), `All policies to ${b === "firewall" ? "this firewall" : b}`)}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {zones.map((a) => (
              <tr key={a.name}>
                <th className="text-left">{head(a.name, from === a.name && !to, () => onPick({ from: from === a.name && !to ? "" : a.name, to: "" }), `All policies from ${a.name}`)}</th>
                {[...zones.map((z) => z.name), "firewall"].map((b) => {
                  const mine = config.policies.filter((p) => p.from === a.name && goal(p) === b);
                  // Traffic inside a zone with one interface does not cross the firewall.
                  if (a.name === b && a.interfaces.length < 2 && !mine.length) return <td key={b} />;
                  const { all, what } = passes(config, mine, b === "firewall" ? (a.access ?? []) : []);
                  const count = mine.reduce((n, p) => n + (hits(p.name) ?? 0), 0);
                  const on = from === a.name && to === b;
                  const Icon = all ? CheckCheck : what ? CircleCheck : Ban;
                  const say = `${a.name} → ${b === "firewall" ? "this firewall" : b}: ${what || "blocked"}`;
                  return (
                    <td key={b} className="p-0">
                      <button
                        type="button"
                        aria-pressed={on}
                        aria-label={say}
                        title={`${say}${count ? `, ${count.toLocaleString()} matches` : ""}`}
                        className={`flex h-8 w-full items-center gap-1.5 rounded-md px-2 text-left text-xs text-ink-2 hover:text-ink ${on ? "ring-2 ring-[var(--az-indicator)]" : ""} ${all ? "bg-good/30" : what ? "bg-good/12" : "bg-bad/10"}`}
                        onClick={() => onPick(on ? { from: "", to: "" } : { from: a.name, to: b })}
                      >
                        <Icon size={14} aria-hidden className={`shrink-0 ${what ? "text-good" : "text-bad"}`} />
                        <span className="min-w-0 flex-1 truncate">{what || "blocked"}</span>
                        {count > 0 && <span className="shrink-0 text-soft tabular-nums">{few.format(count)}</span>}
                      </button>
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}
