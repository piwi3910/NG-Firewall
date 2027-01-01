import type { ReactNode } from "react";
import { Link, useLocation, useSearchParams } from "react-router";
import { type Config, type Event, useDraft } from "./api";
import { live } from "./scope";

/** What the log has to show for a page of settings. With reporting on, the list of all connections says more. */
type Ask = { kind?: string; search?: string };
type Page = { label: string; ask: (c: Config) => Ask | undefined; /** What has to be so before something shows up. */ hint: string };

const logs = "Connections show here when the log of their policy is on, or all of them while reporting is on.";
const connections = (c: Config, search: string): Ask => ({ search, ...(c.reporting?.enabled && { kind: "connection" }) });

/** The pages of settings that write to the log. A page that is added here gets the switch to its entries by itself. */
const pages: Record<string, Page> = {
  "/ips": { label: "Intrusion prevention", ask: () => ({ kind: "ips" }), hint: "Attacks show here, from policies whose traffic is inspected." },
  "/antivirus": { label: "Malware scanning", ask: () => ({ kind: "malware" }), hint: "Files with malware show here, from policies whose downloads are scanned." },
  "/apps": { label: "Apps", ask: (c) => connections(c, "-app:none"), hint: logs },
  "/decryption": { label: "SSL inspection", ask: (c) => connections(c, "-decryption:none"), hint: logs },
  "/web-firewall": { label: "Web firewall", ask: () => ({ kind: "web" }), hint: "Suspicious requests to your websites show here." },
  "/company-accounts": {
    label: "Company accounts",
    // The service refuses private accounts, so the log only has the connections to it.
    ask: (c) => {
      const used = c.policies.filter((p) => p.companyAccounts).map((p) => p.name);
      return used.length ? connections(c, `policy:${used.join(",")}`) : undefined;
    },
    hint: logs,
  },
  "/threats": { label: "Threat blocking", ask: () => ({ kind: "threat" }), hint: "Traffic from and to addresses on a list shows here." },
  "/quarantine": { label: "Quarantine", ask: () => ({ search: "event:quarantine,quarantine-over" }), hint: "Each device that goes into quarantine or leaves it shows here." },
  "/blocked": { label: "Automatic blocks", ask: () => ({ search: "event:sign-in,sender-blocked,sender-over" }), hint: "Repeated failed sign-ins show here, and each sender that is blocked." },
  "/decoy": { label: "Decoy", ask: () => ({ search: 'event:attack "to the decoy"' }), hint: "Who connects to a decoy shows here, at most once an hour for each device." },
  "/behaviour": { label: "Unusual behaviour", ask: () => ({ search: "event:behaviour" }), hint: "What a device does for the first time shows here, once it is known." },
  "/web-filters": { label: "Web filters", ask: () => ({ search: "-webfilter:none" }), hint: "Each blocked website shows here, also when the policy does not log." },
  "/proxy": { label: "Proxy for devices", ask: () => ({ search: "event:proxy-blocked" }), hint: "What the settings of the proxy refuse shows here." },
};
/** DNS has a log of its own. */
const dns: Record<string, string> = { "/dns-filtering": "DNS filtering", "/dns-groups": "Device groups" };
const activity = "/dns-activity";

const ofKind: Record<string, string> = { ips: "/ips", malware: "/antivirus", web: "/web-firewall", threat: "/threats" };
const ofEvent: Record<string, string> = { quarantine: "/quarantine", "quarantine-over": "/quarantine", "sign-in": "/blocked", "sender-blocked": "/blocked", "sender-over": "/blocked", behaviour: "/behaviour", "proxy-blocked": "/proxy" };

/** The pages with the settings behind an entry of the log. */
export function settingsOf(e: Event) {
  const decoy = e.event === "attack" && e.text?.includes("to the decoy") ? "/decoy" : undefined;
  const all = [ofKind[e.kind], ofEvent[e.event ?? ""], decoy, e.decryption && "/decryption"];
  return all.flatMap((to) => (to ? [{ to, label: pages[to]!.label }] : []));
}

/** The settings that the log is open for: those somebody came from, unless another kind was chosen since. */
function settingsFor(params: URLSearchParams) {
  const from = params.get("of") ?? "";
  return ofKind[params.get("kind") ?? ""] ?? (pages[from] ? from : undefined);
}
export const hintFor = (params: URLSearchParams) => pages[settingsFor(params) ?? ""]?.hint;

/** How the log was left, by page of settings, so that going back and forth keeps the filters. Only until the page loads again. */
const left = new Map<string, { asked: string; now: string }>();
let dnsFrom = "/dns-filtering";

/** Remembers the filters of the log for the way back to it. */
export function keepLog(params: URLSearchParams) {
  const k = left.get(params.get("of") ?? "");
  if (!k) return;
  const now = new URLSearchParams(params);
  now.delete("event");
  // Only as long as it still shows what belongs to these settings.
  const asked = new URLSearchParams(k.asked.split("?")[1]);
  const same = now.get("kind") === asked.get("kind") && (now.get("search") ?? "").includes(asked.get("search") ?? "");
  k.now = same ? `/log?${now}` : k.asked;
}

function useLogOf(page: string) {
  const config = useDraft().data?.config;
  const ask = config && pages[page]?.ask(config);
  if (!ask) return undefined;
  const asked = `/log?${new URLSearchParams({ of: page, ...ask })}`;
  const before = left.get(page);
  const to = before?.asked === asked ? before.now : asked;
  return { to, onClick: () => void left.set(page, { asked, now: to }) };
}

/** A link to the entries of this page of settings, in a sentence. */
export function LogLink({ children }: { children: ReactNode }) {
  const log = useLogOf(useLocation().pathname);
  return live && log ? <Link {...log}>{children}</Link> : children;
}

type Other = { to: string; label: string; onClick?: () => void };

function Two({ name, settings, log }: { name: string; settings?: Other; log?: Other }) {
  const item = (here: string, other?: Other) =>
    other ? (
      <Link to={other.to} onClick={other.onClick} className="az-seg__item no-underline!">{other.label}</Link>
    ) : (
      <span aria-current="page" className="az-seg__item az-seg__item--active">{here}</span>
    );
  return (
    <nav aria-label={`Settings and log: ${name}`} className="az-seg">
      {item("Settings", settings)}
      {item("Log", log)}
    </nav>
  );
}

function ToLog({ page }: { page: string }) {
  const log = useLogOf(page);
  return log ? <Two name={pages[page]!.label} log={{ ...log, label: "Log" }} /> : null;
}

/** Goes back and forth between settings and what they write to the log. It is part of the head of every page that has both. */
export function SettingsAndLog() {
  const { pathname } = useLocation();
  const [params] = useSearchParams();
  if (!live) return null;
  if (pathname === "/log") {
    const to = settingsFor(params);
    return to ? <Two name={pages[to]!.label} settings={{ to, label: `${pages[to]!.label} settings` }} /> : null;
  }
  if (pathname === activity) return <Two name={dns[dnsFrom]!} settings={{ to: dnsFrom, label: `${dns[dnsFrom]} settings` }} />;
  if (dns[pathname]) return <Two name={dns[pathname]} log={{ to: activity, label: "Log", onClick: () => void (dnsFrom = pathname) }} />;
  return pages[pathname] ? <ToLog page={pathname} /> : null;
}
