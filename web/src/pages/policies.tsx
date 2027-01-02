import { useQuery } from "@tanstack/react-query";
import { ArrowDown, ArrowDownToLine, ArrowUpToLine, Ban, Bot, Bug, Building2, CalendarClock, Check as CheckIcon, ChevronDown, Copy, CornerDownRight, EllipsisVertical, Filter, Gauge, Globe, Grid3x3, Hand, KeyRound, Layers, List, LockKeyhole, type LucideIcon, MapPin, MapPinned, Monitor, Network, Pencil, Plus, Power, Replace, Route, ScrollText, Server, ShieldAlert, ShieldCheck, SquareCheck, Stethoscope, Tag as TagIcon, Trash2, Users, X, FileX } from "lucide-react";
import { Fragment, type ReactNode, useContext, useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { Link, useNavigate, useSearchParams } from "react-router";
import { type Config, client, drop, samePath, take, textOf, useDraft, useEdit, useRename, useRights } from "../api";
import { Replaced, useGlobal } from "../central";
import { CollectionPage, Handle, Removal, Words } from "../collection";
import { Editor, type Field, type Item } from "../form";
import { Select } from "../picker";
import { bandwidths, ipsField, keywordField, openAt, place, PolicyDialog, prefer, QuickEdit, senderFields, sentTo, type Spot, wayOutFields } from "../policy";
import { live as onFirewall, scope } from "../scope";
import { Making, making } from "../making";
import { Hover, NearMenu } from "../near";
import { logPage, word } from "../search";
import { plannedIn } from "../ipam";
import { addressNamed } from "../known";
import { aboutService } from "../services";
import { OffNote } from "../turn";
import { ZoneMap, ZonePair } from "../zones";
import { Button, Cell, Check, Choice, Dialog, IconButton, Notice, PageHead, Panel, Switch, Table, Tag, when } from "../ui";
import { Act } from "./dashboard";
import { useSecurityCheck } from "./securitycheck";
import { descriptionField, disabledField, nameColumn, nameField, names, NetworkTranslation } from "./collections";
import { texts } from "../texts/policies";

type Policy = Config["policies"][number];
type Standard = NonNullable<Config["standards"]>[number];

const list = (v: unknown) => (v as string[] | undefined) ?? [];

/** How long ago a policy was used, in the largest unit that fits. */
const ago = (iso: string) => {
  const minutes = (Date.now() - Date.parse(iso)) / 60_000;
  const [n, unit] = minutes < 60 ? [minutes, "minute"] : minutes < 1440 ? [minutes / 60, "hour"] : [minutes / 1440, "day"];
  return minutes < 1 ? "hit just now" : `last ${new Intl.RelativeTimeFormat("en").format(-Math.floor(n as number), unit as "day")}`;
};

/** What the link to the settings of something takes along, for the way back. */
const from = (p: Item) => ({ back: { to: openAt("/policies", "policies", p.name), label: `Policy ${String(p.name)}` } });

/** The first standard between two zones that says something about key, as the firewall finds it. */
const standardOf = (c: Config, a: string, b: string, key: keyof Standard) => (c.standards ?? []).find((s) => !s.disabled && s[key] !== undefined && (!s.from || s.from === a) && s.to === b);

/** Where the objects of a type get their contents, for those that nobody types in. */
const filledBy: Record<string, string> = {
  dns: "follows host names", feed: "a list from the web", dynamic: "filled by programs, policies and monitors", interface: "follows an interface", zone: "follows a zone",
  device: "follows devices", user: "follows people", country: "follows a list of countries", tag: "follows routes",
};

/** What kind of thing an address object is, before one reads its name. */
const objectIcons: Record<string, LucideIcon> = { static: Monitor, group: Layers, dns: Globe, feed: List, interface: Network, zone: Network, device: Monitor, user: Users, country: MapPin, tag: TagIcon };

/** What is in an address object, without leaving the list. */
function ObjectCard({ o, by, kind }: { o: Config["addresses"][number]; by?: string; kind?: string }) {
  const now = useQuery({ queryKey: ["objects"], queryFn: () => take(client.GET("/objects")), enabled: onFirewall, staleTime: 10_000 }).data?.find((x) => x.name === o.name);
  const holds = [o.values, o.members, o.interfaces, o.zones, o.devices, o.kinds, o.systems, o.users, o.tags, o.countries, o.url ? [o.url] : undefined].flatMap((x) => (x as string[] | undefined) ?? []);
  return (
    <>
      <p className="font-medium text-ink">{o.name}</p>
      <p className="text-xs text-soft">{[kind, o.description, by && `fills itself: ${by}`].filter(Boolean).join(" · ") || (o.type === "group" ? "Group of objects" : "Address object")}</p>
      {holds.length > 0 && (
        <ul className="mt-2 space-y-0.5 font-mono text-xs text-ink-2">
          {holds.slice(0, 8).map((v) => (
            <li key={v} className="truncate">{v}</li>
          ))}
          {holds.length > 8 && <li className="text-soft">and {holds.length - 8} more</li>}
        </ul>
      )}
      {now && <p className="mt-2 text-xs text-soft">{now.count.toLocaleString()} {now.count === 1 ? "entry" : "entries"} now</p>}
      <p className="mt-2 text-[11px] text-soft">Click to open</p>
    </>
  );
}

/** Services and apps. The ports show without leaving the list. */
function Traffic({ p, config }: { p: Policy; config: Config }) {
  const services = p.services ?? [];
  const apps = p.apps ?? [];
  if (!services.length && !apps.length) return <span className="text-soft">any</span>;
  return (
    <span className="flex max-w-xs flex-wrap gap-1.5">
      {services.slice(0, 6).map((name) => {
        const s = aboutService(config, name);
        const label = <Tag mono>{name}</Tag>;
        if (!s) return <Fragment key={name}>{label}</Fragment>;
        return (
          <Hover
            key={name}
            card={() => (
              <>
                <p className="font-medium text-ink">{name}</p>
                {s.title && <p className="text-xs text-soft">{s.title}</p>}
                <p className="mt-2 font-mono text-xs text-ink-2">{s.traffic}</p>
              </>
            )}
          >
            {s.own ? (
              <Link to={openAt("/services", "services", name)} state={from(p as unknown as Item)} className="no-underline! hover:opacity-80">
                {label}
              </Link>
            ) : (
              // The keyboard reaches what it says, too.
              <span tabIndex={0} className="rounded-sm">{label}</span>
            )}
          </Hover>
        );
      })}
      {services.length > 6 && <span className="text-soft">and {services.length - 6} more</span>}
      {apps.length > 0 && <Words of={apps} />}
    </span>
  );
}

/** A cell with a button that changes what is in it. */
const Changeable = ({ what, onChange, children }: { what: string; onChange?: (near: DOMRect) => void; children: ReactNode }) =>
  onChange ? (
    <div className="group/cell flex items-start gap-1">
      <div className="min-w-0">{children}</div>
      <button
        type="button"
        aria-label={`Change ${what}`}
        title={`Change ${what}`}
        className="-my-0.5 shrink-0 rounded-sm p-1 text-soft opacity-0 group-hover/cell:opacity-100 hover:bg-hover hover:text-ink focus-visible:opacity-100 pointer-coarse:opacity-70"
        onClick={(e) => onChange(e.currentTarget.parentElement!.getBoundingClientRect())}
      >
        <Pencil size={12} aria-hidden />
      </button>
    </div>
  ) : (
    children
  );

/** Address objects by name, each a link to where it is defined. */
function Objects({ of, config, policy }: { of: unknown; config: Config; policy: Item }) {
  if (list(of).length === 0) return <span className="text-soft">any</span>;
  return (
    <span className="flex max-w-xs flex-wrap gap-1.5">
      {list(of).map((name) => {
        const plan = config.addresses.some((a) => a.name === name) ? undefined : plannedIn(config).find((p) => p.name === name);
        if (plan)
          return (
            <Hover key={name} card={() => <ObjectCard o={{ name, description: plan.description, type: "static", values: [plan.value] }} kind={plan.kind} />}>
              <Link to={openAt("/address-plan", plan.list, name)} state={from(policy)} className="no-underline! hover:opacity-80">
                <Tag mono><MapPinned size={12} aria-hidden className="text-soft" />{name}</Tag>
              </Link>
            </Hover>
          );
        const o = addressNamed(config, name);
        const by = filledBy[o?.type ?? ""];
        const Icon = objectIcons[o?.type ?? ""];
        const label = <Tag mono>{Icon && <Icon size={12} aria-hidden className="text-soft" />}{by ? `${name} ↻` : name}</Tag>;
        if (!o) return <Fragment key={name}>{label}</Fragment>;
        return (
          <Hover key={name} card={() => <ObjectCard o={o} by={by} />}>
            <Link to={openAt("/addresses", "addresses", name)} state={from(policy)} className="no-underline! hover:opacity-80">
              {label}
            </Link>
          </Hover>
        );
      })}
    </span>
  );
}

const Chip = ({ icon: Icon, to, state, tone, title, children }: { icon: LucideIcon; to: string; state?: unknown; tone?: "good" | "warn" | "bad" | "plain"; title?: string; children: ReactNode }) => (
  <Link to={to} state={state} title={title ?? "Open the settings"} className="underline-offset-2 hover:underline">
    <Tag tone={tone}><Icon size={12} aria-hidden />{children}</Tag>
  </Link>
);

const senderWords = (s: NonNullable<Policy["sender"]>) => (s.use === "keep" ? "no source NAT" : s.use === "address" ? `source NAT: ${s.address ?? "?"}` : "source NAT: masquerade");
const guardWords = (g: NonNullable<Policy["guard"]>) =>
  `DoS protection per source: ${[g.newPerMinute && `${g.newPerMinute} sessions/min`, g.open && `${g.open} concurrent sessions`, g.scans && `${g.scans} destinations/min`].filter(Boolean).join(", ")}${g.then === "block" ? `, block source ${g.minutes ?? 10} min` : ""}`;
const wayWords = (w: NonNullable<Policy["wayOut"]>) =>
  w.normal ? "policy routing: main table" : `policy routing: ${[w.lines?.join(", ") || w.interface || w.gateway || "any member", w.site && `through ${w.site}`, w.prefer && w.prefer !== "order" && prefer[w.prefer], w.quality].filter(Boolean).join(", ")}${w.strict ? ", no fallback" : ""}`;

/** What a policy does besides its decision. Each part leads to its own settings. */
function Then({ p, config, servers }: { p: Policy; config: Config; servers?: { up: number; all: number } }) {
  const state = from(p as unknown as Item);
  const looks = p.ips === "detect" || p.ips === "block";
  const on = config.ips?.enabled;
  return (
    <span className="flex max-w-md flex-wrap gap-1.5">
      {p.sendTo?.reverseProxy && (
        <Chip icon={Globe} to={openAt("/reverse-proxy", "reverseProxies", p.sendTo.reverseProxy)} state={state}>
          reverse proxy {p.sendTo.reverseProxy}
        </Chip>
      )}
      {p.sendTo?.pool && (
        <Chip icon={Server} to={openAt("/server-pools", "serverPools", p.sendTo.pool)} state={state} tone={servers && servers.up === 0 ? "bad" : servers && servers.up < servers.all ? "warn" : "plain"}>
          → {p.sendTo.pool}
          {servers ? `, ${servers.up} of ${servers.all} up` : ""}
        </Chip>
      )}
      {p.sendTo?.address && (
        <Tag>
          <Server size={12} aria-hidden />→ {p.sendTo.address}
          {p.sendTo.port ? `, port ${p.sendTo.port}` : ""}
        </Tag>
      )}
      {p.sendTo?.certificate && (
        <Chip icon={KeyRound} to={openAt("/certificates", "certificates", p.sendTo.certificate)} state={state}>
          certificate {p.sendTo.certificate}
        </Chip>
      )}
      {p.webFirewall?.mode && (
        <Chip icon={ShieldCheck} to={p.webFirewall.profile ? openAt("/web-firewall", "webFirewall.profiles", p.webFirewall.profile) : "/web-firewall"} state={state} tone={p.webFirewall.mode === "block" ? "good" : "warn"}>
          WAF: {p.webFirewall.mode === "block" ? "prevent" : p.webFirewall.mode}
        </Chip>
      )}
      {p.signIn?.enabled && (
        <Chip icon={Users} to="/sign-in" state={state} tone="good">
          pre-authentication
        </Chip>
      )}
      {looks && (
        <Chip icon={ShieldAlert} to="/ips" state={state} tone={on ? "good" : "warn"} title={on ? undefined : "Intrusion prevention is disabled"}>
          {on ? `IPS: ${p.ips === "block" ? "prevent" : p.ips}` : "IPS: engine disabled"}
        </Chip>
      )}
      {p.ips === "off" && <Chip icon={ShieldAlert} to="/ips" state={state}>IPS: disabled</Chip>}
      {p.antivirus && (
        <Chip icon={Bug} to="/antivirus" state={state} tone={config.antivirus?.enabled ? "good" : "warn"} title={config.antivirus?.enabled ? undefined : "Malware scanning is disabled"}>
          {config.antivirus?.enabled ? `malware: ${p.antivirus}` : "malware: engine disabled"}
        </Chip>
      )}
      {p.webFilter && (
        <Chip icon={Filter} to={openAt("/web-filters", "webFilters", p.webFilter)} state={state} tone="good">
          web filter: {p.webFilter}
        </Chip>
      )}
      {(p.blockFileTypes ?? []).map((t) => (
        <Chip icon={FileX} key={t} to={openAt("/file-types", "fileTypes", t)} state={state} tone="good">
          no {t}
        </Chip>
      ))}
      {p.tls && (
        <Chip icon={LockKeyhole} to="/decryption" state={state} tone={config.decryption?.enabled && (p.tls === "check" || on || (p.tls === "open" && (p.blockFileTypes?.length || (p.antivirus && config.antivirus?.enabled)))) ? "good" : "warn"}>
          {config.decryption?.enabled ? `SSL: ${{ check: "certificate inspection", open: "full inspection", "own-servers": "inbound inspection" }[p.tls]}` : "SSL inspection disabled"}
        </Chip>
      )}
      {p.ai && (
        <Chip icon={Bot} to="/ai" state={state} tone={config.aiGateway?.enabled && config.decryption?.enabled ? "good" : "warn"}>
          {!config.aiGateway?.enabled ? "AI gateway disabled" : p.ai === "gateway-only" ? "AI gateway, others blocked" : "AI gateway"}
        </Chip>
      )}
      {p.tenantRestriction && (
        <Chip icon={Building2} to={openAt("/company-accounts", "tenantRestrictions", p.tenantRestriction)} state={state} tone={config.decryption?.enabled ? "good" : "warn"}>
          tenants: {p.tenantRestriction}
        </Chip>
      )}
      {p.bandwidth && <Chip icon={Gauge} to={openAt("/shaping", "bandwidths", p.bandwidth)} state={state}>shaping: {p.bandwidth}{p.bandwidthFor === "receiver" && " (destination)"}</Chip>}
      {p.wayOut && (p.wayOut.lines?.length || p.wayOut.site ? <Chip icon={Route} to="/sdwan" state={state}>{wayWords(p.wayOut)}</Chip> : <Tag><Route size={12} aria-hidden />{wayWords(p.wayOut)}</Tag>)}
      {p.sender && <Tag><Replace size={12} aria-hidden />{senderWords(p.sender)}</Tag>}
      {p.guard && (p.guard.then === "block" ? <Chip icon={Hand} to="/blocked" state={state} tone="good" title="Show who is blocked">{guardWords(p.guard)}</Chip> : <Tag><Hand size={12} aria-hidden />{guardWords(p.guard)}</Tag>)}
      {(p.during ?? []).map((t) => (
        <Chip icon={CalendarClock} key={t} to={openAt("/time-ranges", "timeRanges", t)} state={state}>
          schedule: {t}
        </Chip>
      ))}
      {p.setTag && <Chip icon={TagIcon} to="/tags" state={state}>sets tag {p.setTag}</Chip>}
      {p.addSourceTo && <Chip icon={Plus} to={openAt("/addresses", "addresses", p.addSourceTo)} state={state}>adds source to {p.addSourceTo}</Chip>}
      {p.log && (onFirewall ? <Chip icon={ScrollText} to={logPage(p.logKeyword ? word("keyword", p.logKeyword) : word("policy", p.name))} state={state} title="Show its entries">log{p.logKeyword ? `: ${p.logKeyword}` : ""}</Chip> : <Tag><ScrollText size={12} aria-hidden />log</Tag>)}
    </span>
  );
}

const acts = {
  allow: { tone: "good", label: "allow", icon: CheckIcon, edge: "[&>td:first-child]:shadow-[inset_3px_0_0_var(--color-good)]" },
  deny: { tone: "bad", label: "deny", icon: Ban, edge: "[&>td:first-child]:shadow-[inset_3px_0_0_var(--color-bad)]" },
  reject: { tone: "bad", label: "reject", icon: X, edge: "[&>td:first-child]:shadow-[inset_3px_0_0_var(--color-bad)]" },
  continue: { tone: "plain", label: "continue", icon: ArrowDown, edge: "" },
  apply: { tone: "plain", label: "rule set", icon: Layers, edge: "" },
} as const;
const Decision = ({ p }: { p: Policy }) => {
  const { tone, label, icon: Icon } = acts[p.action];
  return <Tag tone={tone}><Icon size={12} strokeWidth={2.5} aria-hidden />{label}</Tag>;
};

/** The columns that rows of policies share, after the name. */
export function PolicyCells({ p, config, servers, onChange }: { p: Policy; config: Config; servers?: { up: number; all: number }; /** Missing when the list cannot change it. */ onChange?: (spot: Spot, near: DOMRect) => void }) {
  const i = p as unknown as Item;
  const to = sentTo(config, p);
  const at = (spot: Spot) => onChange && ((near: DOMRect) => onChange(spot, near));
  return (
    <>
      <Cell>
        <Changeable what={`the source of ${p.name}`} onChange={at("sources")}>
          <Objects of={p.sources} config={config} policy={i} />
          {!!p.users?.length && <span className="mt-1 flex items-center gap-1.5 text-xs text-soft">by <Words of={p.users} /></span>}
          {!!p.tags?.length && <span className="mt-1 flex items-center gap-1.5 text-xs text-soft">tag <Words of={p.tags} /></span>}
          {!!p.dscp?.length && <span className="mt-1 flex items-center gap-1.5 text-xs text-soft">DSCP <Words of={p.dscp} /></span>}
        </Changeable>
      </Cell>
      <Cell>
        <Changeable what={`the destination of ${p.name}`} onChange={to?.hostNames?.length ? undefined : at("destinations")}>
          {to?.hostNames?.length ? <Words of={to.hostNames} /> : p.sendTo && !p.destinations?.length ? <span className="text-soft">firewall</span> : <Objects of={p.destinations} config={config} policy={i} />}
          {to?.path && <p className="mt-1 text-xs text-soft">below {to.path}</p>}
        </Changeable>
      </Cell>
      <Cell>
        <Changeable what={`the service of ${p.name}`} onChange={at("services")}>
          <Traffic p={p} config={config} />
        </Changeable>
      </Cell>
      <Cell>
        <Changeable what={`the action of ${p.name}`} onChange={at("action")}>
          <Decision p={p} />
        </Changeable>
      </Cell>
      <Cell>
        <Changeable what={`the security profiles and log of ${p.name}`} onChange={at("checks")}>
          <Then p={p} config={config} servers={servers} />
        </Changeable>
      </Cell>
    </>
  );
}

const kinds = {
  all: () => true,
  servers: (p: Policy) => !!p.sendTo,
  addresses: (p: Policy) => !!p.sender || !!p.sendTo,
  way: (p: Policy) => !!p.wayOut,
  checks: (p: Policy) => !!(p.ips || p.antivirus || p.webFirewall || p.signIn?.enabled || p.tls || p.webFilter || p.blockFileTypes?.length || p.ai || p.tenantRestriction),
};

export const standardFields: Field[] = [
  nameField,
  descriptionField,
  { key: "from", label: "From zone", help: texts.from, type: "choice", none: "Any zone", options: names("zones") },
  { key: "to", label: "To zone", help: texts.to, type: "choice", options: making((c, i) => [...names("zones")(c, i), { value: "firewall", label: "Firewall (local)" }], "zones") },
  ...senderFields.map((f) => (f.key === "sender.use" ? { ...f, none: "No source NAT" } : f)).map((f) => ({ ...f, show: (i: Item) => i.to !== "firewall" && (f.show?.(i) ?? true) })),
  { ...ipsField, label: "IPS action", none: "Disabled", show: (i) => i.to !== "firewall" },
  { key: "bandwidth", label: "Traffic shaping", type: "choice", none: "Unlimited", options: bandwidths, help: texts.bandwidth, show: (i) => i.to !== "firewall" },
  ...wayOutFields.map((f) => ({ ...f, more: true, show: (i: Item) => i.to !== "firewall" && (f.show?.(i) ?? true) })),
  { key: "quiet", label: "Do not log implicit deny", help: texts.quiet, type: "check", more: true },
  { ...keywordField, help: texts.forImplicitDeny, more: true },
  disabledField,
];

const orderKey = "kvguard-policies-in-order";
const storedOrder = () => {
  try {
    return localStorage.getItem(orderKey) === "1";
  } catch {
    return false; // the browser refuses storage
  }
};

const mapKey = "kvguard-policies-map";
/** What somebody chose, or else whether the map leaves room for the list. */
const storedMap = () => {
  try {
    return localStorage.getItem(mapKey);
  } catch {
    return null;
  }
};

const title = (zone: string, any: string) => (zone === "firewall" ? "firewall" : zone || any);

export function Policies() {
  const draft = useDraft();
  const edit = useEdit();
  const rename = useRename();
  const { operate } = useRights();
  const global = useGlobal();
  const hits = useQuery({ queryKey: ["policies"], queryFn: () => take(client.GET("/status/policies")), refetchInterval: 5000, enabled: onFirewall });
  const advice = useSecurityCheck(true);
  const published = useQuery({ queryKey: ["published"], queryFn: () => take(client.GET("/status/published")), refetchInterval: 5000, enabled: onFirewall, retry: false });
  const [open, setOpen] = useState<{ item: Item; isNew: boolean; /** Where a new one goes, when one chose that. */ next?: { to: string; below: boolean } } | null>(null);
  const [cell, setCell] = useState<{ spot: Spot; near: DOMRect; item: Item } | null>(null);
  const [menu, setMenu] = useState<{ name: string; at: { left: number; top: number; bottom: number } } | null>(null);
  const [picked, setPicked] = useState<string[]>([]);
  const [dropping, setDropping] = useState(false); // asks before it deletes several
  const [flat, setFlat] = useState(storedOrder);
  const [map, setMap] = useState(storedMap);
  const go = useNavigate();
  const [standard, setStandard] = useState<Item | null>(null);
  const [leaving, setLeaving] = useState("");
  const [search, setSearch] = useState("");
  const [zones, setZones] = useState({ from: "", to: "" });
  const [folded, setFolded] = useState<string[]>([]);
  const [closed, setClosed] = useState<string[]>([]); // rule sets that do not show their policies
  const [said, setSaid] = useState("");
  const [query, setQuery] = useSearchParams();
  const wanted = query.get("open");
  // In the address, so that links and the button back of the browser lead to it.
  const view = query.get("view") ?? "";
  const kind = Object.hasOwn(kinds, view) ? (view as keyof typeof kinds) : "all";
  const setKind = (k: keyof typeof kinds) => setQuery((q) => (k === "all" ? q.delete("view") : q.set("view", k), q), { replace: true });
  const loaded = !!draft.data;
  // Another dialog asks for the one of a policy or a standard.
  const asked = useContext(Making);
  const visited = asked?.kind === "policies" ? draft.data?.config.policies.find((p) => p.name === asked.at?.[0]) : undefined;
  const gone = asked?.kind === "policies" && loaded && !visited;
  useEffect(() => {
    if (gone) asked?.onDone();
  }, [gone]);
  // The list with this entry is in one of the views. It opens the entry by itself.
  const translation = !asked && !!wanted?.startsWith("networkTranslations:");
  useEffect(() => {
    if (translation && kind !== "addresses") setKind("addresses");
  }, [translation, kind]);
  const managed = (name: string) => global.paths.some((p) => p.length === 2 && samePath(p, ["policies", name]));
  useEffect(() => {
    if (asked || !draft.data || !wanted?.startsWith("policies:")) return;
    const name = wanted.slice("policies:".length);
    const item = draft.data.config.policies.find((p) => p.name === name);
    if (item && operate && !managed(name)) setOpen({ item: item as unknown as Item, isNew: false });
    else setSearch(name);
    setQuery((q) => (q.delete("open"), q), { replace: true });
  }, [wanted, loaded]);
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config, problems, changes, serverZones } = draft.data;
  const policies = config.policies;
  const change = (f: (c: Config) => void) => edit.mutateAsync(f);
  const quietly = (f: (c: Config) => void) => void change(f).catch(() => {}); // the page shows why

  /** A policy counts where its traffic goes, which its servers can tell. */
  const goal = (p: Policy) => p.to || serverZones?.[p.name] || "";
  const keyOf = (a: string, b: string) => `${a} ${b}`;
  const groupOf = (p: Policy) => keyOf(p.from, goal(p));
  const own = scope.kind === "shared" ? [] : config.zones;
  const pairs = new Map<string, { from: string; to: string }>();
  // Those for any zone also count in the groups below them, so they stand first.
  for (const p of policies) if (!p.from || !goal(p)) pairs.set(groupOf(p), { from: p.from, to: goal(p) });
  for (const a of own) for (const b of [...own.map((z) => z.name), "firewall"]) if (a.name !== b || a.interfaces.length > 1) pairs.set(keyOf(a.name, b), { from: a.name, to: b });
  for (const p of policies) if (!pairs.has(groupOf(p))) pairs.set(groupOf(p), { from: p.from, to: goal(p) });

  const words = search.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const narrowed = words.length > 0 || kind !== "all";
  const matches = (p: Policy) => {
    const set = p.action === "apply" ? config.ruleSets?.find((s) => s.name === p.ruleSet)?.policies : undefined;
    const text = (textOf(p) + (set ? set.map(textOf).join() : "")).toLowerCase();
    return words.every((w) => text.includes(w)) && (kinds[kind](p) || !!set?.some(kinds[kind]));
  };
  const groups = [...pairs]
    .map(([key, pair]) => ({ key, ...pair, all: policies.flatMap((p, i) => (groupOf(p) === key ? i : [])) }))
    .map((g) => ({ ...g, of: g.all.filter((i) => matches(policies[i]!)) }))
    .filter((g) => (!zones.from || g.from === zones.from || !g.from) && (!zones.to || g.to === zones.to || !g.to) && (!narrowed || g.of.length > 0));

  const add = (pair: { from?: string; to?: string }) => setOpen({ item: { name: "", from: "", to: "", action: "allow", ...pair }, isNew: true });
  const move = (g: number[], at: number, to: number) => {
    setSaid(`${policies[at]?.name} is now ${g.indexOf(to) + 1} of ${g.length}`);
    quietly((c) => void c.policies.splice(to, 0, ...c.policies.splice(at, 1)));
  };
  const save = async (item: Item, old?: string, next?: { to: string; below: boolean }) => {
    await change((c) => place(c, item, old, next));
    if (old !== undefined && item.name !== old) await rename.mutateAsync({ collection: "policies", from: old, to: String(item.name) });
  };
  const turn = (names: string[], on: boolean) =>
    quietly((c) => {
      for (const p of c.policies)
        if (names.includes(p.name)) {
          if (on) delete p.disabled;
          else p.disabled = true;
        }
    });
  /** The copy is turned off, because it would do the same as the first one. */
  const copy = (name: string) =>
    quietly((c) => {
      const i = c.policies.findIndex((p) => p.name === name);
      if (i < 0) throw new Error(`The policy ${name} does not exist any more.`);
      let as = `${name}-copy`;
      for (let n = 2; c.policies.some((p) => p.name === as); n++) as = `${name}-copy-${n}`;
      c.policies.splice(i + 1, 0, { ...structuredClone(c.policies[i]!), uuid: undefined, name: as, disabled: true });
    });
  /** Turns the log of what is blocked by default on or off, for one pair of zones. */
  const setQuiet = (a: string, b: string, quiet: boolean) =>
    quietly((c) => {
      const all = (c.standards ??= []);
      const s = standardOf(c, a, b, "quiet");
      if (s && s.from === a) s.quiet = quiet;
      else {
        const mine = all.find((x) => x.from === a && x.to === b && !x.disabled);
        if (mine && !s) mine.quiet = quiet;
        else {
          let name = `${a}-to-${b}`;
          for (let n = 2; all.some((x) => x.name === name); n++) name = `${a}-to-${b}-${n}`;
          all.unshift({ name, from: a, to: b, quiet });
        }
      }
      // What says nothing more is not needed.
      c.standards = all.filter((x) => !(x.quiet === false && Object.keys(x).every((k) => ["name", "from", "to", "quiet"].includes(k)) && !all.some((y) => y !== x && !y.from && y.to === x.to && y.quiet)));
      if (c.standards.length === 0) delete c.standards;
    });
  const countOf = (name: string) => {
    const h = hits.data?.find((x) => x.name === name);
    return h && (h.total ?? h.matches);
  };
  const allMatches = policies.reduce((n, p) => n + (countOf(p.name) ?? 0), 0);
  const mapped = own.length > 0 && (map ? map === "1" : own.length <= 8);
  const uses = (name: string) => {
    const share = allMatches ? (countOf(name) ?? 0) / allMatches : 0;
    const h = hits.data?.find((h) => h.name === name);
    const hint = advice.data?.findings.find((f) => f.kind === "policy" && !f.accepted && f.path?.[1] === name.split(".")[0] && f.path?.[0] === "policies");
    return (
      <>
        {h && (
          <div className="w-24 2xl:w-40">
            <p className="flex flex-wrap items-baseline justify-between gap-x-2 whitespace-nowrap">
              <span title={`${h.matches.toLocaleString()} new connections since the last commit${h.since ? `, ${(h.total ?? 0).toLocaleString()} since ${when(h.since)}` : ""}`}>{(h.total ?? h.matches).toLocaleString()}</span>
              {h.since && <span className="text-xs text-soft">{h.last ? ago(h.last) : "no hits"}</span>}
            </p>
            {allMatches > 0 && (
              <div title={`${new Intl.NumberFormat("en", { style: "percent", maximumFractionDigits: 1 }).format(share)} of all hits`} className="mt-1 h-1 overflow-hidden rounded-full bg-hover">
                <div className="h-full rounded-full bg-receive" style={{ width: `${share * 100}%`, minWidth: share ? 2 : 0 }} />
              </div>
            )}
          </div>
        )}
        {hint && (
          <Link className="text-xs whitespace-nowrap text-link" to="/security-check" title={hint.title}>
            Advice
          </Link>
        )}
      </>
    );
  };
  const serversOf = (name: string) => {
    const s = published.data?.find((x) => x.name === name)?.servers;
    return s?.length ? { up: s.filter((x) => x.state === "up" || x.state === "unchecked").length, all: s.length } : undefined;
  };
  const span = 7 + (onFirewall ? 1 : 0);

  /** The rule at the end of each pair, which nobody can take away. */
  const Blocked = ({ a, b, short = false }: { a: string; b: string; /** Only its log. */ short?: boolean }) => {
    const quiet = !!standardOf(config, a, b, "quiet")?.quiet;
    return (
      <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
        {!short && <Tag tone="bad"><Ban size={12} strokeWidth={2.5} aria-hidden />implicit deny</Tag>}
        <Check checked={!quiet} disabled={!operate || edit.isPending} aria-label={`Log implicit deny from ${a} to ${title(b, "")}`} onChange={(e) => setQuiet(a, b, !e.target.checked)}>
          Log
        </Check>
      </span>
    );
  };
  /** What a zone may use on the firewall, which its own settings decide after the policies. */
  const access = (zone: string) => own.find((z) => z.name === zone)?.access ?? [];

  const Standards = ({ a, b }: { a: string; b: string }) => {
    const sender = standardOf(config, a, b, "sender");
    const way = standardOf(config, a, b, "wayOut");
    const ips = standardOf(config, a, b, "ips");
    const said = [sender?.sender && senderWords(sender.sender), way?.wayOut && wayWords(way.wayOut), ips?.ips && ips.ips !== "off" && `IPS: ${ips.ips === "block" ? "prevent" : ips.ips}`].filter(Boolean);
    return <span className="text-xs font-normal text-soft">{said.length > 0 && `Zone defaults: ${said.join(" · ")}`}</span>;
  };
  const openStandard = (a: string, b: string) => {
    const mine = config.standards?.find((s) => s.from === a && s.to === b) ?? config.standards?.find((s) => !s.from && s.to === b);
    let name = `${a}-to-${b}`;
    for (let n = 2; config.standards?.some((s) => s.name === name); n++) name = `${a}-to-${b}-${n}`;
    setStandard((mine as unknown as Item | undefined) ?? { name, from: a, to: b });
  };
  const newStandard = !config.standards?.some((s) => s.name === standard?.name);

  const standards = (
    <CollectionPage
      part
      name="standards"
      noun="zone default"
      title="Zone defaults"
      about={texts.zoneDefaults}
      ordered
      empty="No zone defaults: no source NAT, main routing table, no inspection."
      fresh={() => ({ name: "", to: "" })}
      columns={[
        nameColumn,
        { head: "Zones", cell: (i) => `${title(String(i.from ?? ""), "any zone")} → ${title(String(i.to), "?")}` },
        { head: "Source NAT", cell: (i) => (i.sender ? senderWords(i.sender as NonNullable<Policy["sender"]>) : <span className="text-soft">none</span>) },
        { head: "Policy routing", cell: (i) => (i.wayOut ? wayWords(i.wayOut as NonNullable<Policy["wayOut"]>) : <span className="text-soft">main table</span>) },
        { head: "IPS", cell: (i) => (i.ips && i.ips !== "off" ? (i.ips === "block" ? "prevent" : String(i.ips)) : <span className="text-soft">disabled</span>) },
        { head: "Traffic shaping", cell: (i) => (i.bandwidth ? String(i.bandwidth) : <span className="text-soft">unlimited</span>) },
        { head: "Implicit deny", cell: (i) => (i.quiet ? "not logged" : i.logKeyword ? `logged: ${String(i.logKeyword)}` : <span className="text-soft">logged</span>) },
      ]}
      fields={standardFields}
    />
  );
  const removal = leaving && <Removal collection="policies" name={leaving} noun="policy" onClose={() => setLeaving("")} onRemove={() => change((c) => drop(c.policies, (p) => p.name === leaving))} />;
  const dialog = (item: Item, isNew: boolean, onClose: () => void, onDelete?: () => void) => (
    <PolicyDialog
      title={isNew ? "Add policy" : `Policy ${String(item.name)}`}
      initial={item}
      isNew={isNew}
      config={config}
      problems={problems}
      path={isNew ? [] : ["policies", String(item.name)]}
      taken={policies.map((p) => p.name).filter((n) => isNew || n !== item.name)}
      onClose={onClose}
      onDelete={onDelete}
      onSave={(edited) => save(edited, isNew ? undefined : String(item.name), isNew ? open?.next : undefined)}
      back={(name) => openAt("/policies", "policies", name)}
    />
  );
  /** One policy, with those of its rule set below it. all are those it can change places with. */
  const row = (i: number, all: number[]) => {
    const p = policies[i]!;
    const central = managed(p.name);
    const mine = operate && !central;
    const touched = changes.some((c) => samePath(c.path, ["policies", p.name]));
    const set = p.action === "apply" ? config.ruleSets?.find((s) => s.name === p.ruleSet) : undefined;
    const inside = set?.policies.filter((r) => (!r.from || r.from === p.from) && (!r.to || r.to === p.to)) ?? [];
    const shut = closed.includes(p.name);
    return (
      <Fragment key={p.name}>
        <tr
      data-order={i}
      data-policy={p.name}
      aria-selected={picked.includes(p.name)}
      className={`${p.disabled ? "" : acts[p.action].edge} ${p.disabled ? "[&>td:not(:first-child):not(:last-child)]:opacity-50" : ""} ${picked.includes(p.name) ? "[&>td]:bg-[var(--az-selected-bg)]!" : ""}`}
      onClick={(e) => {
        // A click on the row itself picks it, with Ctrl, ⌘ or Shift next to others.
        if (!mine || (e.target as Element).closest("a, button, input, dialog") || !e.currentTarget.contains(e.target as Node) || getSelection()?.toString()) return;
        const more = e.ctrlKey || e.metaKey || e.shiftKey;
        setPicked(picked.includes(p.name) ? (more ? picked.filter((x) => x !== p.name) : []) : more ? [...picked, p.name] : [p.name]);
      }}
      onDoubleClick={(e) => {
        if (mine && !(e.target as Element).closest("a, button, input")) setOpen({ item: p as unknown as Item, isNew: false });
      }}
      onContextMenu={(e) => {
        if (!mine || (e.target as Element).closest("a")) return;
        e.preventDefault();
        setMenu({ name: p.name, at: { left: e.clientX, top: e.clientY, bottom: e.clientY } });
      }}
    >
          <Cell>
            <div className="flex items-start gap-1.5">
              {operate && !central && !narrowed && all.length > 1 && <Handle name={p.name} at={all.indexOf(i)} of={all} busy={edit.isPending} onMove={(to) => move(all, i, to)} />}
              <span className="flex h-6 shrink-0 items-center gap-1.5">
              <Switch on={!p.disabled} label={`${p.name} enabled`} title={p.disabled ? "Disabled. Click to enable" : "Enabled. Click to disable"} disabled={!mine || edit.isPending} onClick={() => turn([p.name], !!p.disabled)} />
              {flat && <span className="w-5 text-right text-xs text-soft tabular-nums">{i + 1}</span>}
            </span>
            <div className="min-w-0 pt-0.5 2xl:min-w-32">
                <span className="font-medium">{p.name}</span>
                {touched && (
                  <span className="ml-2">
                    <Tag tone="warn">edited</Tag>
                  </span>
                )}
                <OffNote off={!!p.disabled} path={["policies", p.name]} className="ml-2" />
                {flat && <p className="mt-1 flex items-center gap-1.5 text-xs text-ink-2"><ZonePair config={config} from={p.from} to={goal(p)} other={p.sendTo ? "its servers" : "any zone"} /></p>}
              {p.description && <p className="text-xs text-soft">{p.description}</p>}
                {central && (
                  <div className="mt-1.5">
                    <Tag>from the central server</Tag>
                    <Replaced own={global.own(["policies", p.name])} />
                  </div>
                )}
                {problems
                  .filter((x) => samePath(x.path, ["policies", p.name]))
                  .map((x) => (
                    <p key={x.message} className="mt-1 max-w-sm text-xs text-bad">
                      {x.message}
                    </p>
                  ))}
              </div>
            </div>
          </Cell>
          {p.action === "apply" ? (
            <td colSpan={5}>
              <span className="flex flex-wrap items-center gap-2">
                <Tag>rule set</Tag>
                <Link className="text-link" to={openAt("/rule-sets", "ruleSets", p.ruleSet)} state={from(p as unknown as Item)}>
                  {p.ruleSet || "?"}
                </Link>
                <button type="button" aria-expanded={!shut} className="text-xs text-soft hover:text-ink" onClick={() => setClosed(shut ? closed.filter((x) => x !== p.name) : [...closed, p.name])}>
                  {shut ? `Show its ${inside.length === 1 ? "policy" : `${inside.length} policies`}` : "Hide its policies"}
                </button>
              </span>
            </td>
          ) : (
            <PolicyCells p={p} config={config} servers={serversOf(p.name)} onChange={mine ? (spot, near) => setCell({ spot, near, item: p as unknown as Item }) : undefined} />
          )}
          {onFirewall && <Cell className="tabular-nums">{p.action === "apply" ? "" : uses(p.name)}</Cell>}
          <Cell className="w-0 py-1">
            <div className={operate && !central ? "flex justify-end" : "hidden"}>
              <IconButton label={`Edit ${p.name}`} onClick={() => setOpen({ item: p as unknown as Item, isNew: false })}>
                <Pencil size={16} />
              </IconButton>
              <IconButton
                label={`More for ${p.name}`}
                aria-haspopup
                onClick={(e) => {
                  const { left, top, bottom } = e.currentTarget.getBoundingClientRect();
                  setMenu({ name: p.name, at: { left, top, bottom } });
                }}
              >
                <EllipsisVertical size={16} />
              </IconButton>
            </div>
          </Cell>
        </tr>
        {!shut &&
          inside.map((r) => (
            <tr key={r.name} data-inside={p.name} className={p.disabled || r.disabled ? "opacity-55" : ""}>
              <Cell>
                <span className="flex items-center gap-1.5 pl-6">
                  <CornerDownRight size={14} aria-hidden className="shrink-0 text-soft" /> {r.name}
                </span>
              </Cell>
              <PolicyCells p={{ ...r, from: p.from, to: p.to }} config={config} servers={serversOf(`${p.name}.${r.name}`)} />
              {onFirewall && <Cell className="tabular-nums">{uses(`${p.name}.${r.name}`)}</Cell>}
              <Cell />
            </tr>
          ))}
      </Fragment>
    );
  };

  type Group = (typeof groups)[number];
  const bare = groups.filter((g) => g.all.length === 0);
  const gap = (
    <tr aria-hidden>
      <td colSpan={span} className="h-3 bg-page p-0!" />
    </tr>
  );
  const buttons = (g: Group) =>
    operate && (
      <span className="ml-auto flex shrink-0 items-center">
        {!!g.from && !!g.to && g.to !== "firewall" && (
          <Button look="quiet" className="compact" aria-label={`Zone defaults from ${g.from} to ${g.to}`} onClick={() => openStandard(g.from, g.to)}>
            Zone defaults
          </Button>
        )}
        <Button look="quiet" className="compact" aria-label={`Add policy: ${title(g.from, "any zone")} → ${title(g.to, g.from ? "its servers" : "any zone")}`} onClick={() => add({ from: g.from, to: g.to })}>
          <Plus size={16} /> Add
        </Button>
      </span>
    );
  const opened = (g: Group) =>
    g.to === "firewall" &&
    access(g.from).length > 0 && (
      <span className="flex flex-wrap items-center gap-2">
        <Tag tone="good"><CheckIcon size={12} strokeWidth={2.5} aria-hidden />allow</Tag> {access(g.from).join(", ")}
        <Link className="text-xs text-link" to={openAt("/zones", "zones", g.from)} state={{ back: { to: "/policies", label: "Policies" } }}>
          local services of the zone
        </Link>
      </span>
    );

  const filtered = narrowed || !!zones.from || !!zones.to;
  const inOrder = policies.flatMap((p, i) => (matches(p) && (!zones.from || !p.from || p.from === zones.from) && (!zones.to || !goal(p) || goal(p) === zones.to) ? i : []));
  const chosen = policies.filter((p) => picked.includes(p.name));
  const target = menu && policies.find((p) => p.name === menu.name);
  const insert = (p: Policy, below: boolean) => setOpen({ item: { name: "", from: p.from, to: p.to, action: "allow" }, isNew: true, next: { to: p.name, below } });

  if (asked?.kind === "standards") return standards;
  if (asked)
    return (
      visited &&
      createPortal(
        <>
          {dialog(visited as unknown as Item, false, () => asked.onDone(), () => setLeaving(visited.name))}
          {removal}
        </>,
        document.body,
      )
    );

  return (
    <>
      <PageHead title="Policies" about={texts.policies}>
        {onFirewall && (
          <Link to="/troubleshoot" className="no-underline!">
            <Button tabIndex={-1}>
              <Stethoscope size={16} /> Policy lookup
            </Button>
          </Link>
        )}
        {operate && (
          <Button look="main" onClick={() => add(zones)}>
            <Plus size={16} /> Add policy
          </Button>
        )}
      </PageHead>
      <div className="mb-4 space-y-2 empty:hidden">
        {(edit.error || rename.error) && <Notice tone="bad">{(edit.error ?? rename.error)?.message}</Notice>}
        {problems
          .filter((p) => p.path[0] === "policies" && p.path.length === 1)
          .map((p) => (
            <Notice key={p.message} tone="bad">
              {p.message}
            </Notice>
          ))}
      </div>
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <Choice
          label="Show"
          value={kind}
          onChange={setKind}
          options={[
            { value: "all", label: "Everything" },
            { value: "servers", label: "Port forwards and load balancers" },
            { value: "addresses", label: "NAT" },
            { value: "way", label: "Policy routing" },
            { value: "checks", label: "Security profiles" },
          ]}
        />
        <Choice
          label="View"
          value={flat ? "order" : "zones"}
          onChange={(v) => {
            setFlat(v === "order");
            try {
              localStorage.setItem(orderKey, v === "order" ? "1" : "");
            } catch {
              // It lasts until the page is loaded again.
            }
          }}
          options={[
            { value: "zones", label: "By zone pair" },
            { value: "order", label: "By sequence" },
          ]}
        />
        {own.length > 0 && (
          <Button
            aria-pressed={mapped}
            className={mapped ? "bg-hover!" : ""}
            onClick={() => {
              setMap(mapped ? "0" : "1");
              try {
                localStorage.setItem(mapKey, mapped ? "0" : "1");
              } catch {
                // It lasts until the page is loaded again.
              }
            }}
          >
            <Grid3x3 size={16} /> Zone map
          </Button>
        )}
        <div className="flex min-w-0 flex-1 basis-[min(35rem,100%)] flex-wrap gap-3">
          {!mapped && (
            <>
              <Select label="From zone" className="w-auto!" value={zones.from} onChange={(from) => setZones({ ...zones, from })} options={[{ value: "", label: "From any zone" }, ...config.zones.map((z) => ({ value: z.name, label: `From ${z.name}` }))]} />
              <Select label="To zone" className="w-auto!" value={zones.to} onChange={(to) => setZones({ ...zones, to })} options={[{ value: "", label: "To any zone" }, ...config.zones.map((z) => ({ value: z.name, label: `To ${z.name}` })), { value: "firewall", label: "To firewall" }]} />
            </>
          )}
          <input aria-label="Search policies" type="search" className="field min-w-48 flex-1" placeholder="Name, address, server, check" value={search} onChange={(e) => setSearch(e.target.value)} />
        </div>
      </div>
      {mapped && <ZoneMap config={config} goal={goal} hits={countOf} from={zones.from} to={zones.to} onPick={setZones} />}
      {mapped && (zones.from || zones.to) && (
        <p className="mb-3 flex flex-wrap items-center gap-2 text-sm text-ink-2">
          Only <ZonePair config={config} from={zones.from} to={zones.to} />
          <Button look="quiet" className="compact" onClick={() => setZones({ from: "", to: "" })}>
            <X size={14} /> Show all
          </Button>
        </p>
      )}
      <Panel className="max-2xl:[&_td]:px-2 max-2xl:[&_th]:px-2">
        <Table filtered head={["Name", "Source", "Destination", "Service or app", "Action", "Then", ...(onFirewall ? ["Hit count"] : []), ""]} empty={narrowed ? (kind === "addresses" && !words.length && !zones.from && !zones.to ? "No policy translates addresses by itself. What holds for whole zones and networks is below." : "No matching policies.") : "No zones yet. Add them on the page Zones, and each pair shows here."}>
          {flat
            ? [
                ...inOrder.map((i) => row(i, filtered ? [] : inOrder)),
                <tr key="block" data-block="all">
                  <td colSpan={span} className="py-2! text-sm text-soft shadow-[inset_3px_0_0_var(--az-bad-strong)]">
                    <span className="flex items-center gap-3 pl-6">
                      <Tag tone="bad"><Ban size={12} strokeWidth={2.5} aria-hidden />implicit deny</Tag> between all zones
                    </span>
                  </td>
                </tr>,
              ]
            : [
                ...groups.filter((g) => g.all.length > 0).map((g, n) => {
                  const real = !!g.from && !!g.to;
                  const fold = folded.includes(g.key);
                  return (
                    <Fragment key={g.key}>
                      {n > 0 && gap}
                      <tr data-group={g.key}>
                        <td colSpan={span} className="bg-raised py-1.5!">
                          <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
                            <button type="button" aria-expanded={!fold} className="flex min-w-0 items-center gap-x-2 text-left font-semibold text-ink" onClick={() => setFolded(fold ? folded.filter((f) => f !== g.key) : [...folded, g.key])}>
                              <ChevronDown size={16} aria-hidden className={fold ? "-rotate-90" : ""} />
                              <ZonePair config={config} from={g.from} to={g.to} other={g.from ? "its servers" : "any zone"} />
                            </button>
                            <span className="text-xs text-soft">
                              {real ? <Standards a={g.from} b={g.to} /> : g.from ? "Destination zone unknown" : "These also count for the pairs below, before their own policies"}
                            </span>
                            {fold && real && <Blocked a={g.from} b={g.to} />}
                            {buttons(g)}
                          </div>
                        </td>
                      </tr>
                      {!fold && g.of.map((i) => row(i, g.all))}
                      {!fold && real && (
                        <tr data-block={g.key}>
                          <td colSpan={span} className="bg-bad/6 py-1.5! shadow-[inset_3px_0_0_var(--color-bad)]">
                            <div className="flex flex-wrap items-center gap-x-6 gap-y-1 pl-6">
                              {opened(g)}
                              <Blocked a={g.from} b={g.to} />
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                }),
                // Pairs without policies stand together, so that they do not hide those that have some.
                ...(bare.length > 0
                  ? [
                      <Fragment key="bare">
                        {bare.length < groups.length && gap}
                        <tr>
                          <td colSpan={span} className="p-3!">
                            <p className="mb-2 flex items-center gap-2 text-sm text-ink-2">
                              <span className="font-medium text-ink">Zone pairs without policies</span>
                              <Ban size={14} aria-hidden className="text-bad" /> implicit deny, except local services of the zone
                            </p>
                            <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,26rem),1fr))] gap-2">
                              {bare.map((g) => (
                                <div key={g.key} data-group={g.key} className="flex flex-wrap items-center gap-x-3 rounded-md border border-line bg-raised py-0.5 pr-1 pl-3">
                                  <span className="flex min-w-0 items-center gap-2 font-medium text-ink">
                                    <ZonePair config={config} from={g.from} to={g.to} />
                                  </span>
                                  {g.to === "firewall" && access(g.from).length > 0 && (
                                    <Link to={openAt("/zones", "zones", g.from)} state={{ back: { to: "/policies", label: "Policies" } }} title={`${g.from} allows the local services ${access(g.from).join(", ")}`} className="min-w-0 flex-1 basis-0 truncate text-xs text-good">
                                      {access(g.from).join(", ")}
                                    </Link>
                                  )}
                                  <span className="ml-auto flex items-center gap-1">
                                    <Blocked a={g.from} b={g.to} short />
                                    {buttons(g)}
                                  </span>
                                </div>
                              ))}
                            </div>
                          </td>
                        </tr>
                      </Fragment>,
                    ]
                  : []),
              ]}
        </Table>
        {chosen.length > 0 && (
          <div role="toolbar" aria-label="Chosen policies" className="sticky bottom-0 z-10 flex flex-wrap items-center gap-2 border-t border-line-strong bg-raised px-4 py-2 text-sm">
            <span className="mr-2 font-medium text-ink">{chosen.length === 1 ? chosen[0]!.name : `${chosen.length} policies`}</span>
            {chosen.length === 1 && (
              <>
                <Button look="quiet" className="compact" onClick={() => setOpen({ item: chosen[0] as unknown as Item, isNew: false })}><Pencil size={14} /> Edit</Button>
                <Button look="quiet" className="compact" onClick={() => insert(chosen[0]!, false)}><ArrowUpToLine size={14} /> Add above</Button>
                <Button look="quiet" className="compact" onClick={() => insert(chosen[0]!, true)}><ArrowDownToLine size={14} /> Add below</Button>
                <Button look="quiet" className="compact" onClick={() => copy(chosen[0]!.name)}><Copy size={14} /> Duplicate</Button>
                {onFirewall && <Button look="quiet" className="compact" onClick={() => void go(logPage(word("policy", chosen[0]!.name)))}><List size={14} /> Show in the log</Button>}
              </>
            )}
            {chosen.some((p) => p.disabled) && <Button look="quiet" className="compact" onClick={() => turn(picked, true)}><Power size={14} /> Enable</Button>}
            {chosen.some((p) => !p.disabled) && <Button look="quiet" className="compact" onClick={() => turn(picked, false)}><Power size={14} /> Disable</Button>}
            <Button look="quiet" className="compact" onClick={() => (chosen.length === 1 ? setLeaving(chosen[0]!.name) : setDropping(true))}><Trash2 size={14} /> Delete</Button>
            <span className="ml-auto text-xs text-soft max-lg:hidden">Click with Ctrl, ⌘ or Shift to choose more</span>
            <IconButton label="Choose none" onClick={() => setPicked([])}><X size={16} /></IconButton>
          </div>
        )}
        <p role="status" className="sr-only">
          {said}
        </p>
      </Panel>
      {menu && target && (
        <NearMenu label={`More for ${target.name}`} at={menu.at} onClose={() => setMenu(null)}>
          <Act icon={Pencil} onClick={() => setOpen({ item: target as unknown as Item, isNew: false })}>Edit</Act>
          <Act icon={Power} onClick={() => turn([target.name], !!target.disabled)}>{target.disabled ? "Enable" : "Disable"}</Act>
          <Act icon={Copy} onClick={() => copy(target.name)}>Duplicate</Act>
          <hr className="my-1 border-line" />
          <Act icon={ArrowUpToLine} onClick={() => insert(target, false)}>Add a policy above</Act>
          <Act icon={ArrowDownToLine} onClick={() => insert(target, true)}>Add a policy below</Act>
          <Act icon={SquareCheck} onClick={() => setPicked(picked.includes(target.name) ? picked.filter((x) => x !== target.name) : [...picked, target.name])}>{picked.includes(target.name) ? "Do not choose" : "Choose, to change several"}</Act>
          {onFirewall && <Act icon={List} onClick={() => void go(logPage(word("policy", target.name)))}>Show in the log</Act>}
          <hr className="my-1 border-line" />
          <Act icon={Trash2} onClick={() => setLeaving(target.name)}>Delete</Act>
        </NearMenu>
      )}
      {cell && (
        <QuickEdit
          key={cell.spot + String(cell.item.name)}
          spot={cell.spot}
          near={cell.near}
          policy={cell.item}
          config={config}
          onClose={() => setCell(null)}
          onMore={(item) => {
            setCell(null);
            setOpen({ item, isNew: false });
          }}
          onSave={(edited) => save(edited, String(cell.item.name))}
        />
      )}
      {dropping && (
        <Dialog title={`Delete ${chosen.length} policies`} onClose={() => setDropping(false)}>
          <p>They go out of the draft. Nothing changes on the firewall before you commit.</p>
          <ul className="my-4 flex flex-wrap gap-1.5">{chosen.map((p) => <li key={p.name}><Tag mono>{p.name}</Tag></li>)}</ul>
          <div className="flex justify-end gap-2">
            <Button onClick={() => setDropping(false)}>Cancel</Button>
            <Button
              look="danger"
              onClick={() => {
                setDropping(false);
                setPicked([]);
                quietly((c) => void (c.policies = c.policies.filter((p) => !picked.includes(p.name))));
              }}
            >
              Delete
            </Button>
          </div>
        </Dialog>
      )}
      {standards}
      {kind === "addresses" && <NetworkTranslation />}
      {removal}
      {open && dialog(open.item, open.isNew, () => setOpen(null))}
      {standard && (
        <Editor
          title={`Zone defaults: ${title(String(standard.from ?? ""), "any zone")} → ${String(standard.to)}`}
          fields={standardFields}
          initial={standard}
          config={config}
          problems={problems}
          path={newStandard ? [] : ["standards", String(standard.name)]}
          keyField="name"
          of="standards"
          taken={(config.standards ?? []).filter((s) => s.name !== standard.name).map((s) => s.name)}
          onClose={() => setStandard(null)}
          onSave={(item) =>
            change((c) => {
              const all = (c.standards ??= []);
              const i = all.findIndex((s) => s.name === standard.name);
              if (i >= 0) all[i] = item as unknown as Standard;
              // Before those for any zone, which would win otherwise.
              else all.unshift(item as unknown as Standard);
            })
          }
        />
      )}
    </>
  );
}
