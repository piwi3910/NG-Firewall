import { useQueries } from "@tanstack/react-query";
import { ArrowLeft, ArrowRight, Workflow } from "lucide-react";
import { createContext, useContext, useSyncExternalStore } from "react";
import { Link } from "react-router";
import { client, take, useDraft } from "./api";
import { diagrams, type Live, type Part, type Stage, type Step, type Tone } from "./flows";
import { live as onFirewall } from "./scope";
import { sideOf } from "./tunnels";

const all = diagrams(sideOf);

/** Where the answers come from. The keys are those of the pages, so that they share them. */
const sources: { [K in keyof Live]-?: { key: string; ask: () => Promise<Live[K]> } } = {
  aiGateway: { key: "ai-gateway", ask: () => take(client.GET("/status/ai-gateway")) },
  bastion: { key: "bastion", ask: () => take(client.GET("/status/bastion")) },
  blocked: { key: "blocked", ask: () => take(client.GET("/status/blocked")) },
  central: { key: "central", ask: () => take(client.GET("/status/central")) },
  certificates: { key: "certificates", ask: () => take(client.GET("/certificates")) },
  cluster: { key: "cluster", ask: () => take(client.GET("/status/cluster")) },
  controllers: { key: "controllers", ask: () => take(client.GET("/status/controllers")) },
  dnsFilter: { key: "dns-filter", ask: () => take(client.GET("/status/dns-filter")) },
  guests: { key: "guests", ask: () => take(client.GET("/status/guests")) },
  honeypot: { key: "honeypot", ask: () => take(client.GET("/status/honeypot")) },
  incidents: { key: "incidents", ask: () => take(client.GET("/status/incidents")) },
  interfaces: { key: "interfaces", ask: () => take(client.GET("/status/interfaces")) },
  monitors: { key: "monitors", ask: () => take(client.GET("/status/monitors")) },
  neighbors: { key: "neighbors", ask: () => take(client.GET("/status/routing")) },
  portal: { key: "portal", ask: () => take(client.GET("/status/portal")) },
  published: { key: "published", ask: () => take(client.GET("/status/published")) },
  quarantine: { key: "quarantine", ask: () => take(client.GET("/status/quarantine")) },
  radius: { key: "radius", ask: () => take(client.GET("/status/radius")) },
  routes: { key: "routes-total", ask: () => take(client.GET("/status/routes", { params: { query: { limit: 1 } } })) },
  sdwan: { key: "sdwan", ask: () => take(client.GET("/status/sdwan")) },
  time: { key: "time", ask: () => take(client.GET("/status/time")) },
  vpn: { key: "vpn", ask: () => take(client.GET("/status/vpn")) },
  storage: { key: "storage", ask: () => take(client.GET("/status/storage")) },
  workloads: { key: "workload-backups", ask: () => take(client.GET("/status/workload-backups")) },
};

/** The page that is open, and those one may open. Nothing where a page is only there for its dialog. */
export const Around = createContext<{ page: string; open: string[] } | null>(null);

// ---- which ones are hidden, in this browser ----

const key = "kvguard-hidden-diagrams";
const listeners = new Set<() => void>();
let hidden = "";
try {
  hidden = localStorage.getItem(key) ?? "";
} catch {
  // Then it lasts until the page loads again.
}
const isHidden = (title: string) => hidden.split("|").includes(title);
function hide(title: string, yes: boolean) {
  hidden = [...hidden.split("|").filter((t) => t && t !== title), ...(yes ? [title] : [])].join("|");
  try {
    localStorage.setItem(key, hidden);
  } catch {
    // The same.
  }
  for (const l of listeners) l();
}
const watch = (l: () => void) => {
  listeners.add(l);
  return () => void listeners.delete(l);
};

/** The diagram of the page that is open, if it has one. */
function useDiagram() {
  const around = useContext(Around);
  useSyncExternalStore(watch, () => hidden);
  const diagram = around && all.find((d) => d.pages.includes(around.page));
  return diagram ? { ...around, diagram, shown: !isHidden(diagram.title) } : undefined;
}

/** Hides the diagram of a page and shows it again. It is part of the head of every page with one. */
export function DiagramSwitch() {
  const d = useDiagram();
  if (!d) return null;
  const label = d.shown ? "Hide diagram" : "Show diagram";
  return (
    <button type="button" aria-label={label} title={label} aria-expanded={d.shown} className={`az-iconbtn ${d.shown ? "text-link!" : ""}`} onClick={() => hide(d.diagram.title, d.shown)}>
      <Workflow size={16} aria-hidden />
    </button>
  );
}

const tones: Record<Tone, string> = { good: "text-good", warn: "text-warn", bad: "text-bad" };
const Value = ({ of }: { of: Part | Stage }) => (of.value === undefined ? null : <span className={`tabular-nums ${of.tone ? tones[of.tone] : "text-soft"}`}>{of.value}</span>);

/** A name that leads to its page, unless that is the one that is open or one may not see it. */
function Name({ of, page, open, className = "" }: { of: Part | Stage; page: string; open: string[]; className?: string }) {
  if (of.to === page) return <span aria-current="page" className={`${className} text-link`}>{of.name}</span>;
  return of.to && open.includes(of.to) ? <Link to={of.to} className={`${className} text-inherit! no-underline! hover:text-link! hover:underline!`}>{of.name}</Link> : <span className={className}>{of.name}</span>;
}

function Box({ s, page, open }: { s: Stage; page: string; open: string[] }) {
  const here = s.to === page || s.parts?.some((p) => p.to === page);
  return (
    <li className={`flex flex-auto items-center gap-2.5 rounded-md border px-3 py-1.5 ${here ? "border-accent bg-hover" : "border-line bg-raised"}`}>
      <s.icon size={18} aria-hidden className={`shrink-0 ${s.off ? "text-soft" : "text-link"}`} />
      <div className="text-xs leading-4 whitespace-nowrap">
        <div className="flex items-baseline gap-2">
          <Name of={s} page={page} open={open} className={`text-sm font-medium ${s.off ? "text-soft" : "text-ink"}`} />
          <Value of={s} />
        </div>
        {Boolean(s.parts?.length) && (
          <ul className="flex gap-x-2.5">
            {s.parts!.map((p) => (
              <li key={p.name} className={`flex gap-1 ${p.off ? "text-soft" : "text-ink-2"}`}>
                <Name of={p} page={page} open={open} />
                <Value of={p} />
              </li>
            ))}
          </ul>
        )}
      </div>
    </li>
  );
}

const Arrow = ({ s }: { s: Step }) => (
  <li className="flex min-w-14 flex-none flex-col items-center justify-center text-xs whitespace-nowrap text-soft">
    <span className="px-1 leading-4">{s.step}</span>
    <span aria-hidden className="flex w-full items-center">
      {s.both && <ArrowLeft size={12} className="-mr-2.5 shrink-0 text-link" />}
      <span className="h-px flex-1 bg-line-strong" />
      <ArrowRight size={12} className="-ml-2.5 shrink-0 text-link" />
    </span>
    {/* So that the line is in the middle of the boxes. */}
    <span aria-hidden className="h-4" />
  </li>
);

/** How the feature of a page works, with what the firewall has of it now. flows.ts says what is in it. */
export function PageDiagram() {
  const d = useDiagram();
  const config = useDraft().data?.config;
  const needs = (d?.shown && d.diagram.needs) || [];
  const answers = useQueries({ queries: needs.map((n) => ({ queryKey: [sources[n].key], queryFn: sources[n].ask as () => Promise<unknown>, refetchInterval: 5000, enabled: onFirewall, retry: false })) });
  if (!d?.shown || !config) return null;
  const live = Object.fromEntries(needs.map((n, i) => [n, answers[i]?.data])) as Live;
  return (
    <figure aria-label={d.diagram.title} className="az-card mb-4 overflow-x-auto">
      <ol className="flex min-w-max items-stretch p-2.5">{d.diagram.draw(config, live).map((s, i) => ("step" in s ? <Arrow key={i} s={s} /> : <Box key={i} s={s} page={d.page} open={d.open} />))}</ol>
    </figure>
  );
}
