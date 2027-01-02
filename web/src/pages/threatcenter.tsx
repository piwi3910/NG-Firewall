import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { FilterX, Pause, Play } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { client, take, useAction, useDraft, useRights } from "../api";
import { Part } from "../card";
import { colors, Legend, Ranking, TimeChart } from "../charts";
import { Catalogue } from "../feeds";
import { openAt } from "../policy";
import { Select } from "../picker";
import type { components } from "../schema";
import { live as onFirewall, scope } from "../scope";
import { texts } from "../texts/threatcenter";
import { Button, Cell, Choice, Dialog, IconButton, Notice, PageHead, Panel, Table, Tag, when } from "../ui";

type Schemas = components["schemas"];
type Threat = Schemas["ThreatEvent"];
type Origin = Schemas["ThreatOrigin"];

/** The parts of the firewall that find threats, and where their settings are. */
export const origins: Record<Origin, { label: string; to: string }> = {
  ips: { label: "Intrusion prevention", to: "/ips" },
  reputation: { label: "Threat blocking", to: "/threats" },
  dns: { label: "DNS filtering", to: "/dns-filtering" },
  "web-filter": { label: "Web filter", to: "/web-filters" },
  malware: { label: "Malware scanning", to: "/antivirus" },
  waf: { label: "WAF", to: "/web-firewall" },
  flood: { label: "DoS protection", to: "/policies" },
  honeypot: { label: "Honeypot", to: "/decoy" },
  quarantine: { label: "Quarantine", to: "/quarantine" },
  blocklist: { label: "Automatic blocklist", to: "/blocked" },
};
const originOf = (v: string) => origins[v as Origin]?.label ?? v;

const countryNames = new Intl.DisplayNames(["en"], { type: "region" });
const country = (code: string) => {
  try {
    return countryNames.of(code) ?? code;
  } catch {
    return code;
  }
};
const whole = (v: number) => Math.round(v).toLocaleString();
const severities = { critical: "bad", major: "bad", minor: "warn", informational: "plain" } as const;

export const State = ({ t }: { t: Threat }) => <Tag tone={t.blocked ? "bad" : "warn"}>{t.blocked ? "blocked" : "detected"}</Tag>;

/** The time, with the day when it is not today. */
export function moment(iso: string) {
  const d = new Date(iso);
  const time = { hour: "2-digit", minute: "2-digit", second: "2-digit" } as const;
  return d.toDateString() === new Date().toDateString() ? d.toLocaleTimeString(undefined, time) : d.toLocaleString(undefined, { month: "short", day: "numeric", ...time });
}

export const useThreatSummary = () => useQuery({ queryKey: ["threat-summary"], queryFn: () => take(client.GET("/status/threat-center", { params: { query: { hours: 24 } } })), refetchInterval: 15_000, enabled: onFirewall });

/** What can be allowed or blocked about a threat. */
function decisions(t: Threat) {
  const out: { about: Schemas["ThreatDecision"]["about"]; value: string; label: string; actions: ("allow" | "block")[] }[] = [];
  if (t.source === "ips" && t.signature) out.push({ about: "signature", value: t.signature, label: `Signature ${t.signature}`, actions: ["allow", "block"] });
  if (t.source === "ips" && t.category && /^[a-z0-9][a-z0-9_.-]*$/.test(t.category)) out.push({ about: "category", value: t.category, label: `Category ${t.category}`, actions: ["allow", "block"] });
  if (t.remote) out.push({ about: "address", value: t.remote, label: `Address ${t.remote}`, actions: t.source === "reputation" ? ["allow"] : ["allow", "block"] });
  if (t.source === "dns" && t.domain) out.push({ about: "domain", value: t.domain, label: `Domain ${t.domain}`, actions: ["allow", "block"] });
  return out;
}

function Details({ t, onClose }: { t: Threat; onClose: () => void }) {
  const { operate } = useRights();
  const blocking = useDraft().data?.config.threatBlocking?.enabled;
  const decide = useAction((body: Schemas["ThreatDecision"]) => take(client.POST("/threat-decisions", { body })));
  const from = origins[t.source];
  const rows: [string, React.ReactNode][] = [
    ["Time", when(t.time)],
    ["Found by", <Link key="l" to={from.to}>{from.label}</Link>],
    ["Device", t.device && `${t.deviceName ? `${t.deviceName}, ` : ""}${t.device}`],
    ["Remote address", t.remote && `${t.remote}${t.country ? `, ${country(t.country)}` : ""}`],
    ["Direction", t.device && t.remote ? (t.outward ? "Outbound" : "Inbound") : undefined],
    ["Service", t.port],
    ["Domain", t.domain],
    ["Signature (SID)", t.signature],
    ["Category", t.category],
    ["List", t.list],
    ["Policy", t.policy && <Link key="p" to={openAt("/policies", "policies", t.policy)}>{t.policy}</Link>],
  ];
  const choices = decisions(t).filter((d) => d.about !== "address" || blocking);
  return (
    <Dialog title={t.title} onClose={onClose}>
      <p className="mb-3 flex gap-2">
        <State t={t} /> {t.severity && <Tag tone={severities[t.severity]}>{t.severity}</Tag>}
      </p>
      <dl className="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1.5 text-sm">
        {rows.filter(([, v]) => v).map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-soft">{k}</dt>
            <dd className="break-all">{v}</dd>
          </div>
        ))}
      </dl>
      {decide.error && <div className="mt-4"><Notice tone="bad">{decide.error.message}</Notice></div>}
      {decide.data && <div className="mt-4"><Notice tone="good">{decide.data.text}.</Notice></div>}
      {operate && choices.length > 0 && (
        <ul className="mt-4 divide-y divide-line border-y border-line">
          {choices.map((d) => (
            <li key={d.about} className="flex items-center justify-between gap-4 py-2 text-sm">
              <span className="break-all">{d.label}</span>
              <span className="flex shrink-0 gap-2">
                {d.actions.map((action) => (
                  <Button key={action} disabled={decide.isPending} onClick={() => decide.mutate({ action, about: d.about, value: d.value })}>
                    {action === "block" ? "Block" : d.about === "signature" || d.about === "category" ? "Suppress" : "Allow"}
                  </Button>
                ))}
              </span>
            </li>
          ))}
        </ul>
      )}
      <div className="mt-4 flex justify-end gap-3">
        {(t.remote || t.domain) && (
          <Link className="self-center text-sm" to={`/threats?${new URLSearchParams({ lookup: (t.source === "dns" ? t.domain : t.remote) ?? t.domain ?? "" })}`}>
            Look up in feeds
          </Link>
        )}
        {t.event && (
          <Link className="self-center text-sm" to={`/log?${new URLSearchParams({ search: t.signature ? `signature:${t.signature}` : t.remote ? `address:${t.remote}` : t.device ? `address:${t.device}` : "", ...(t.source === "blocklist" || t.source === "quarantine" || t.source === "honeypot" ? { kind: "system" } : {}) })}`}>
            Show in log
          </Link>
        )}
        <Button onClick={onClose}>Close</Button>
      </div>
    </Dialog>
  );
}

function Feed() {
  const [query, setQuery] = useSearchParams();
  const [live, setLive] = useState(true);
  const [open, setOpen] = useState<Threat>();
  const get = (k: string) => query.get(k) ?? "";
  const set = (k: string, v: string) => setQuery((q) => (v ? q.set(k, v) : q.delete(k), q), { replace: true });
  const asked = { source: (get("source") || undefined) as Origin | undefined, device: get("device") || undefined, search: get("search") || undefined, blocked: get("state") ? get("state") === "blocked" : undefined, since: get("since") || undefined, until: get("until") || undefined };
  const filtered = Object.values(asked).some((v) => v !== undefined);
  const s = useQuery({
    queryKey: ["threat-events", asked],
    queryFn: () => take(client.GET("/status/threat-center/events", { params: { query: { ...asked, limit: 100 } } })),
    refetchInterval: live ? 2000 : false,
    placeholderData: keepPreviousData,
    enabled: onFirewall,
  });
  return (
    <Panel title="Live feed" about={texts.feed}>
      <div className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-2.5">
        <input aria-label="Search" type="search" className="field max-w-60" placeholder="Signature, address, country" value={get("search")} onChange={(e) => set("search", e.target.value)} />
        <input aria-label="Device" type="search" className="field max-w-52" placeholder="Device" value={get("device")} onChange={(e) => set("device", e.target.value.trim())} />
        <Select label="Found by" className="w-auto! max-w-56" value={get("source")} onChange={(v) => set("source", v)} options={[{ value: "", label: "All protections" }, ...Object.entries(origins).map(([value, o]) => ({ value, label: o.label }))]} />
        <Choice label="Result" value={get("state")} options={[{ value: "", label: "All" }, { value: "blocked", label: "Blocked" }, { value: "detected", label: "Detected" }]} onChange={(v) => set("state", v)} />
        {(asked.since || asked.until) && <Tag>{`${asked.since ? when(asked.since) : "…"} to ${asked.until ? when(asked.until) : "now"}`}</Tag>}
        <span className="ml-auto flex gap-1">
          {filtered && (
            <IconButton label="Clear filters" onClick={() => setQuery({}, { replace: true })}>
              <FilterX size={16} />
            </IconButton>
          )}
          <IconButton label={live ? "Pause" : "Live"} onClick={() => setLive(!live)}>
            {live ? <Pause size={16} /> : <Play size={16} />}
          </IconButton>
        </span>
      </div>
      {s.error && <Notice tone="bad">{s.error.message}</Notice>}
      <Table filtered head={["Time", "Threat", "Result", "Found by", "Device", "Remote address", "Policy"]} empty={s.isPending ? "Loading…" : filtered ? "No threat matches." : "No threats were found."}>
        {(s.data ?? []).map((t) => (
          <tr key={t.id} className="cursor-pointer hover:bg-hover" onClick={() => setOpen(t)}>
            <Cell className="text-xs whitespace-nowrap tabular-nums">{moment(t.time)}</Cell>
            <Cell>
              <button type="button" className="text-left break-words hover:underline" onClick={() => setOpen(t)}>
                {t.title}
              </button>
              <p className="text-xs text-soft">{[t.category, t.severity].filter(Boolean).join(", ")}</p>
            </Cell>
            <Cell>
              <State t={t} />
            </Cell>
            <Cell className="text-sm">{originOf(t.source)}</Cell>
            <Cell>
              {t.deviceName ?? <span className="font-mono text-xs">{t.device ?? "—"}</span>}
              {t.deviceName && <p className="font-mono text-xs text-soft">{t.device}</p>}
            </Cell>
            <Cell>
              <span className="font-mono text-xs">{t.remote ?? "—"}</span>
              {t.country && <p className="text-xs text-soft">{country(t.country)}</p>}
            </Cell>
            <Cell className="text-sm">{t.policy ?? "—"}</Cell>
          </tr>
        ))}
      </Table>
      {open && <Details t={open} onClose={() => setOpen(undefined)} />}
    </Panel>
  );
}

/** Threats of the last day by hour. */
export function ThreatHours({ empty }: { empty: string }) {
  const s = useThreatSummary();
  const go = useNavigate();
  const h = s.data?.hours ?? [];
  const series = [{ label: "Blocked", color: colors.stopped, values: h.map((x) => x.blocked) }, { label: "Detected", color: colors.send, values: h.map((x) => x.total - x.blocked) }];
  return (
    <div className="flex h-full min-h-0 flex-col pt-2">
      <div className="flex items-center justify-between px-4">
        <span className="text-sm tabular-nums">{s.data ? `${whole(s.data.total)} threats, ${whole(s.data.blocked)} blocked` : ""}</span>
        <Legend series={series} />
      </div>
      <div className="min-h-0 flex-1">
        <TimeChart bars label="Threats by hour" series={series} from={Date.parse(h[0]?.value ?? "") || 0} step={3600_000} format={whole} empty={s.error?.message ?? (s.data ? empty : "Loading…")} onPick={(a, b) => void go(`/threat-center?${new URLSearchParams({ since: new Date(a).toISOString(), until: new Date(b).toISOString() })}`)} />
      </div>
    </div>
  );
}

function Tops() {
  const s = useThreatSummary().data;
  const go = useNavigate();
  const rows = (l: Schemas["ThreatCount"][] | undefined, name: (c: Schemas["ThreatCount"]) => string, to: (c: Schemas["ThreatCount"]) => Record<string, string>) =>
    (l ?? []).slice(0, 5).map((c) => ({ key: c.value, label: name(c), value: c.total, text: whole(c.total), title: `${name(c)}: ${whole(c.total)}, ${whole(c.blocked)} blocked`, hint: "Filters the live feed", to: () => void go(`/threat-center?${new URLSearchParams(to(c))}`) }));
  return (
    <div className="grid gap-px border-t border-line bg-line sm:grid-cols-2 xl:grid-cols-4 [&>*]:bg-card">
      <Part title="Found by">
        <Ranking empty="None" rows={rows(s?.sources, (c) => originOf(c.value), (c) => ({ source: c.value }))} />
      </Part>
      <Part title="Devices">
        <Ranking empty="None" rows={rows(s?.devices, (c) => c.label ?? c.value, (c) => ({ device: c.value }))} />
      </Part>
      <Part title="Countries">
        <Ranking empty="None" rows={rows(s?.countries, (c) => country(c.value), (c) => ({ search: c.value }))} />
      </Part>
      <Part title="Threats">
        <Ranking empty="None" rows={rows(s?.threats, (c) => c.value, (c) => ({ search: c.value }))} />
      </Part>
    </div>
  );
}

export function ThreatCenter() {
  return (
    <>
      <PageHead title="Threat center" about={texts.threatCenter} />
      {scope.kind === "shared" ? (
        <Notice tone="info">Each firewall has a live feed of its own. Choose one at the top.</Notice>
      ) : (
        <div className="space-y-4">
          <Panel title="Last 24 hours" about={texts.summary}>
            <div className="h-44">
              <ThreatHours empty="No threats were found." />
            </div>
            <Tops />
          </Panel>
          <Feed />
        </div>
      )}
    </>
  );
}

const kinds = { signatures: { label: "Intrusion prevention", to: "/ips" }, addresses: { label: "Threat blocking", to: "/threats" }, domains: { label: "DNS filtering", to: "/dns-filtering" } };

export function ThreatSources() {
  const s = useQuery({ queryKey: ["threat-sources"], queryFn: () => take(client.GET("/status/threat-center/sources")), refetchInterval: 10_000, enabled: onFirewall });
  return (
    <>
      <PageHead title="Signatures and feeds" about={texts.sources} />
      <div className="space-y-4">
        {scope.kind !== "shared" && (
          <Panel title="Sources">
            <Table sorts head={["Source", "For", "Entries", "Last update", "Last change"]} empty={s.error?.message ?? (s.isPending ? "Loading…" : "None yet.")}>
              {(s.data ?? []).map((x) => (
                <tr key={`${x.kind} ${x.name}`}>
                  <Cell className="font-medium">
                    {x.title ?? x.name} {!x.used && <Tag>not in use</Tag>}
                    {x.title && x.title !== x.name && <p className="text-xs font-normal text-soft">{x.name}</p>}
                  </Cell>
                  <Cell>
                    <Link to={kinds[x.kind].to}>{kinds[x.kind].label}</Link>
                  </Cell>
                  <Cell sort={x.entries} className="tabular-nums">{x.entries.toLocaleString()}</Cell>
                  <Cell sort={x.updated}>
                    {x.updated ? when(x.updated) : "never"}
                    {x.error && <p className="max-w-sm text-xs text-bad">{x.error}</p>}
                  </Cell>
                  <Cell sort={x.changed}>
                    {x.changed ? when(x.changed) : "—"}
                    {x.added ? <p className="text-xs text-soft">{x.added.toLocaleString()} new</p> : null}
                  </Cell>
                </tr>
              ))}
            </Table>
          </Panel>
        )}
        <Catalogue title="Predefined sources" />
      </div>
    </>
  );
}
