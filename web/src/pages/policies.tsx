import { useQuery } from "@tanstack/react-query";
import { ChevronDown, CornerDownRight, Pencil, Plus, Stethoscope, Trash2 } from "lucide-react";
import { Fragment, type ReactNode, useContext, useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { Link, useSearchParams } from "react-router";
import { type Config, client, samePath, take, textOf, useDraft, useEdit, useRename, useRights } from "../api";
import { Replaced, useGlobal } from "../central";
import { CollectionPage, Handle, Removal, Words } from "../collection";
import { Editor, type Field, type Item } from "../form";
import { bandwidths, ipsField, keywordField, openAt, PolicyDialog, prefer, senderFields, wayOutFields } from "../policy";
import { live as onFirewall, scope } from "../scope";
import { Making, making } from "../making";
import { logPage, word } from "../search";
import { Button, Cell, Check, Choice, IconButton, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { useSecurityCheck } from "./securitycheck";
import { descriptionField, disabledField, nameColumn, nameField, names } from "./collections";

type Policy = Config["policies"][number];
type Standard = NonNullable<Config["standards"]>[number];

const list = (v: unknown) => (v as string[] | undefined) ?? [];

/** How long ago a policy was used, in the largest unit that fits. */
const ago = (iso: string) => {
  const minutes = (Date.now() - Date.parse(iso)) / 60_000;
  const [n, unit] = minutes < 60 ? [minutes, "minute"] : minutes < 1440 ? [minutes / 60, "hour"] : [minutes / 1440, "day"];
  return minutes < 1 ? "used just now" : `last ${new Intl.RelativeTimeFormat("en").format(-Math.floor(n as number), unit as "day")}`;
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

/** Address objects by name, each a link to where it is defined. */
function Objects({ of, config, policy }: { of: unknown; config: Config; policy: Item }) {
  if (list(of).length === 0) return <span className="text-soft">any</span>;
  return (
    <span className="flex max-w-xs flex-wrap gap-1.5">
      {list(of).map((name) => {
        const o = config.addresses.find((a) => a.name === name);
        const by = filledBy[o?.type ?? ""];
        const label = <Tag mono>{by ? `${name} ↻` : name}</Tag>;
        if (!o) return <Fragment key={name}>{label}</Fragment>;
        return (
          <Link key={name} to={openAt("/addresses", "addresses", name)} state={from(policy)} title={by ? `Fills itself: ${by}` : "Open this address object"} className="no-underline! hover:opacity-80">
            {label}
          </Link>
        );
      })}
    </span>
  );
}

const Chip = ({ to, state, tone, title, children }: { to: string; state?: unknown; tone?: "good" | "warn" | "bad" | "plain"; title?: string; children: ReactNode }) => (
  <Link to={to} state={state} title={title ?? "Open the settings"} className="underline-offset-2 hover:underline">
    <Tag tone={tone}>{children}</Tag>
  </Link>
);

const senderWords = (s: NonNullable<Policy["sender"]>) => (s.use === "keep" ? "sender unchanged" : s.use === "address" ? `sender ${s.address ?? "?"}` : "sender: address of the way out");
const guardWords = (g: NonNullable<Policy["guard"]>) =>
  `each sender: ${[g.newPerMinute && `${g.newPerMinute} new a minute`, g.open && `${g.open} open`, g.scans && `${g.scans} targets a minute`].filter(Boolean).join(", ")}${g.then === "block" ? `, or blocked for ${g.minutes ?? 10} min` : ""}`;
const wayWords = (w: NonNullable<Policy["wayOut"]>) =>
  w.normal ? "way out: routing table" : `way out: ${[w.lines?.join(", ") || w.interface || w.gateway || "any line", w.site && `through ${w.site}`, w.prefer && w.prefer !== "order" && prefer[w.prefer], w.quality].filter(Boolean).join(", ")}${w.strict ? ", or drop" : ""}`;

/** What a policy does besides its decision. Each part leads to its own settings. */
function Then({ p, config, servers }: { p: Policy; config: Config; servers?: { up: number; all: number } }) {
  const state = from(p as unknown as Item);
  const looks = p.ips === "detect" || p.ips === "block";
  const on = config.ips?.enabled;
  return (
    <span className="flex max-w-md flex-wrap gap-1.5">
      {p.sendTo?.pool && (
        <Chip to={openAt("/server-pools", "serverPools", p.sendTo.pool)} state={state} tone={servers && servers.up === 0 ? "bad" : servers && servers.up < servers.all ? "warn" : "plain"}>
          → {p.sendTo.pool}
          {servers ? `, ${servers.up} of ${servers.all} up` : ""}
        </Chip>
      )}
      {p.sendTo?.address && (
        <Tag>
          → {p.sendTo.address}
          {p.sendTo.port ? `, port ${p.sendTo.port}` : ""}
        </Tag>
      )}
      {p.sendTo?.certificate && (
        <Chip to={openAt("/certificates", "certificates", p.sendTo.certificate)} state={state}>
          certificate {p.sendTo.certificate}
        </Chip>
      )}
      {p.webFirewall?.mode && (
        <Chip to={p.webFirewall.profile ? openAt("/web-firewall", "webFirewall.profiles", p.webFirewall.profile) : "/web-firewall"} state={state} tone={p.webFirewall.mode === "block" ? "good" : "warn"}>
          web firewall: {p.webFirewall.mode}
        </Chip>
      )}
      {p.signIn?.enabled && (
        <Chip to="/sign-in" state={state} tone="good">
          sign in first
        </Chip>
      )}
      {looks && (
        <Chip to="/ips" state={state} tone={on ? "good" : "warn"} title={on ? undefined : "Intrusion prevention is turned off, so nothing is inspected"}>
          {on ? `intrusions: ${p.ips}` : "intrusions: turned off"}
        </Chip>
      )}
      {p.ips === "off" && <Chip to="/ips" state={state}>intrusions: not inspected</Chip>}
      {p.antivirus && (
        <Chip to="/antivirus" state={state} tone={config.antivirus?.enabled ? "good" : "warn"} title={config.antivirus?.enabled ? undefined : "Malware scanning is turned off, so nothing is scanned"}>
          {config.antivirus?.enabled ? `malware: ${p.antivirus}` : "malware: turned off"}
        </Chip>
      )}
      {p.webFilter && (
        <Chip to={openAt("/web-filters", "webFilters", p.webFilter)} state={state} tone="good">
          websites: {p.webFilter}
        </Chip>
      )}
      {p.tls && (
        <Chip to="/decryption" state={state} tone={config.decryption?.enabled && (p.tls === "check" || on || (p.tls === "open" && p.antivirus && config.antivirus?.enabled)) ? "good" : "warn"}>
          {config.decryption?.enabled ? `ssl: ${{ check: "certificates", open: "opened", "own-servers": "own servers" }[p.tls]}` : "ssl inspection turned off"}
        </Chip>
      )}
      {p.ai && (
        <Chip to="/ai" state={state} tone={config.aiGateway?.enabled && config.decryption?.enabled ? "good" : "warn"}>
          {!config.aiGateway?.enabled ? "ai gateway turned off" : p.ai === "gateway-only" ? "ai: only the gateway" : "ai: gateway"}
        </Chip>
      )}
      {p.companyAccounts && (
        <Chip to="/company-accounts" state={state} tone={config.decryption?.enabled ? "good" : "warn"}>
          only company accounts
        </Chip>
      )}
      {p.bandwidth && <Chip to={openAt("/shaping", "bandwidths", p.bandwidth)} state={state}>bandwidth {p.bandwidth}</Chip>}
      {p.wayOut && (p.wayOut.lines?.length || p.wayOut.site ? <Chip to="/sdwan" state={state}>{wayWords(p.wayOut)}</Chip> : <Tag>{wayWords(p.wayOut)}</Tag>)}
      {p.sender && <Tag>{senderWords(p.sender)}</Tag>}
      {p.guard && (p.guard.then === "block" ? <Chip to="/blocked" state={state} tone="good" title="Show who is blocked">{guardWords(p.guard)}</Chip> : <Tag>{guardWords(p.guard)}</Tag>)}
      {(p.during ?? []).map((t) => (
        <Chip key={t} to={openAt("/time-ranges", "timeRanges", t)} state={state}>
          only {t}
        </Chip>
      ))}
      {p.setTag && <Chip to="/tags" state={state}>sets tag {p.setTag}</Chip>}
      {p.addSourceTo && <Chip to={openAt("/addresses", "addresses", p.addSourceTo)} state={state}>remembers in {p.addSourceTo}</Chip>}
      {p.log && (onFirewall ? <Chip to={logPage(p.logKeyword ? word("keyword", p.logKeyword) : word("policy", p.name))} state={state} title="Show its entries">log{p.logKeyword ? `: ${p.logKeyword}` : ""}</Chip> : <Tag>log</Tag>)}
    </span>
  );
}

const acts = { allow: { tone: "good", label: "allow" }, deny: { tone: "bad", label: "deny" }, reject: { tone: "bad", label: "reject" }, continue: { tone: "plain", label: "log only" }, apply: { tone: "plain", label: "rule set" } } as const;
const Act = ({ p }: { p: Policy }) => {
  const { tone, label } = acts[p.action];
  return <Tag tone={tone}>{p.action === "continue" && (p.sendTo || p.sender || p.wayOut || p.bandwidth || p.guard) ? "goes on" : label}</Tag>;
};

/** The columns that rows of policies share, after the name. */
export function PolicyCells({ p, config, servers }: { p: Policy; config: Config; servers?: { up: number; all: number } }) {
  const i = p as unknown as Item;
  return (
    <>
      <Cell>
        <Objects of={p.sources} config={config} policy={i} />
        {!!p.users?.length && <span className="mt-1 flex items-center gap-1.5 text-xs text-soft">by <Words of={p.users} /></span>}
        {!!p.tags?.length && <span className="mt-1 flex items-center gap-1.5 text-xs text-soft">tag <Words of={p.tags} /></span>}
        {!!p.dscp?.length && <span className="mt-1 flex items-center gap-1.5 text-xs text-soft">priority mark <Words of={p.dscp} /></span>}
      </Cell>
      <Cell>
        {p.sendTo?.hostNames?.length ? <Words of={p.sendTo.hostNames} /> : p.sendTo && !p.destinations?.length ? <span className="text-soft">this firewall</span> : <Objects of={p.destinations} config={config} policy={i} />}
        {p.sendTo?.path && <p className="mt-1 text-xs text-soft">below {p.sendTo.path}</p>}
      </Cell>
      <Cell>
        <Words of={[...(p.services ?? []), ...(p.apps ?? [])]} any="any" />
      </Cell>
      <Cell>
        <Act p={p} />
      </Cell>
      <Cell>
        <Then p={p} config={config} servers={servers} />
      </Cell>
    </>
  );
}

const kinds = {
  all: () => true,
  servers: (p: Policy) => !!p.sendTo,
  addresses: (p: Policy) => !!p.sender || !!p.sendTo,
  way: (p: Policy) => !!p.wayOut,
  checks: (p: Policy) => !!(p.ips || p.antivirus || p.webFirewall || p.signIn?.enabled || p.tls || p.webFilter || p.ai || p.companyAccounts),
};

export const standardFields: Field[] = [
  nameField,
  descriptionField,
  { key: "from", label: "From zone", type: "choice", none: "Any zone", options: names("zones") },
  { key: "to", label: "To zone", type: "choice", options: making((c, i) => [...names("zones")(c, i), { value: "firewall", label: "This firewall itself" }], "zones") },
  ...senderFields.map((f) => (f.key === "sender.use" ? { ...f, none: "The sender itself, unchanged" } : f)).map((f) => ({ ...f, show: (i: Item) => i.to !== "firewall" && (f.show?.(i) ?? true) })),
  { ...ipsField, label: "Attacks in this traffic", none: "Do not look for them", show: (i) => i.to !== "firewall" },
  { key: "bandwidth", label: "Bandwidth", type: "choice", none: "Not limited", options: bandwidths, help: "For policies without a bandwidth of their own", show: (i) => i.to !== "firewall" },
  ...wayOutFields.map((f) => ({ ...f, more: true, show: (i: Item) => i.to !== "firewall" && (f.show?.(i) ?? true) })),
  { key: "quiet", label: "Do not log what is blocked by default", type: "check", more: true },
  { ...keywordField, help: "For what is blocked by default", more: true },
  disabledField,
];

const title = (zone: string, any: string) => (zone === "firewall" ? "this firewall" : zone || any);

export function Policies() {
  const draft = useDraft();
  const edit = useEdit();
  const rename = useRename();
  const { operate } = useRights();
  const global = useGlobal();
  const hits = useQuery({ queryKey: ["policies"], queryFn: () => take(client.GET("/status/policies")), refetchInterval: 5000, enabled: onFirewall });
  const advice = useSecurityCheck(true);
  const published = useQuery({ queryKey: ["published"], queryFn: () => take(client.GET("/status/published")), refetchInterval: 5000, enabled: onFirewall, retry: false });
  const [open, setOpen] = useState<{ item: Item; isNew: boolean } | null>(null);
  const [standard, setStandard] = useState<Item | null>(null);
  const [leaving, setLeaving] = useState("");
  const [search, setSearch] = useState("");
  const [zones, setZones] = useState({ from: "", to: "" });
  const [kind, setKind] = useState<keyof typeof kinds>("all");
  const [folded, setFolded] = useState<string[]>([]);
  const [closed, setClosed] = useState<string[]>([]); // rule sets that do not show their policies
  const [said, setSaid] = useState("");
  const [query, setQuery] = useSearchParams();
  const wanted = query.get("open");
  const loaded = !!draft.data;
  // Another dialog asks for the one of a policy or a standard.
  const asked = useContext(Making);
  const visited = asked?.kind === "policies" ? draft.data?.config.policies.find((p) => p.name === asked.at?.[0]) : undefined;
  const gone = asked?.kind === "policies" && loaded && !visited;
  useEffect(() => {
    if (gone) asked?.onDone();
  }, [gone]);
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
  const save = async (item: Item, old?: string) => {
    await change((c) => {
      const i = old === undefined ? -1 : c.policies.findIndex((p) => p.name === old);
      const p = { ...item, name: old ?? item.name } as unknown as Policy;
      if (i >= 0) c.policies[i] = p;
      // One for any zone stands above the groups on this page, so it also has to come first.
      else if (!p.from || (!p.to && !p.sendTo)) c.policies.splice(c.policies.findIndex((x) => x.from && (x.to || x.sendTo)) >>> 0, 0, p);
      // One that decides nothing would never be asked below one that allows everything.
      else if (p.action === "continue") c.policies.splice(c.policies.findIndex((x) => x.action !== "continue" && x.from === p.from && x.to === p.to) >>> 0, 0, p);
      else c.policies.push(p);
    });
    if (old !== undefined && item.name !== old) await rename.mutateAsync({ collection: "policies", from: old, to: String(item.name) });
  };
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
  const uses = (name: string) => {
    const h = hits.data?.find((h) => h.name === name);
    const hint = advice.data?.findings.find((f) => f.kind === "policy" && !f.accepted && f.path?.[1] === name.split(".")[0] && f.path?.[0] === "policies");
    return (
      <>
        {h && (
          <p title={`${h.matches.toLocaleString()} new connections since the last commit${h.since ? `, ${(h.total ?? 0).toLocaleString()} since ${when(h.since)}` : ""}`}>{(h.total ?? h.matches).toLocaleString()}</p>
        )}
        {h?.since && <p className="text-xs whitespace-nowrap text-soft">{h.last ? ago(h.last) : "never used"}</p>}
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
  const Blocked = ({ a, b }: { a: string; b: string }) => {
    const quiet = !!standardOf(config, a, b, "quiet")?.quiet;
    return (
      <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <Tag tone="bad">block</Tag>
        <span>everything else</span>
        <Check checked={!quiet} disabled={!operate || edit.isPending} aria-label={`Log what is blocked by default from ${a} to ${title(b, "")}`} onChange={(e) => setQuiet(a, b, !e.target.checked)}>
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
    const said = [sender?.sender && senderWords(sender.sender), way?.wayOut && wayWords(way.wayOut), ips?.ips && ips.ips !== "off" && `intrusions: ${ips.ips}`].filter(Boolean);
    return <span className="text-xs font-normal text-soft">{said.length > 0 && `Standard: ${said.join(" · ")}`}</span>;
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
      noun="standard"
      title="Standards between zones"
      about="What holds for all policies between two zones that say nothing else, such as hiding inside addresses towards the internet (source NAT)."
      ordered
      empty="No standards. Traffic keeps its sender, follows the routing table and is not inspected."
      fresh={() => ({ name: "", to: "" })}
      columns={[
        nameColumn,
        { head: "Zones", cell: (i) => `${title(String(i.from ?? ""), "any zone")} → ${title(String(i.to), "?")}` },
        { head: "Sender", cell: (i) => (i.sender ? senderWords(i.sender as NonNullable<Policy["sender"]>) : <span className="text-soft">unchanged</span>) },
        { head: "Way out", cell: (i) => (i.wayOut ? wayWords(i.wayOut as NonNullable<Policy["wayOut"]>) : <span className="text-soft">routing table</span>) },
        { head: "Intrusions", cell: (i) => (i.ips ? String(i.ips) : <span className="text-soft">not inspected</span>) },
        { head: "Bandwidth", cell: (i) => (i.bandwidth ? String(i.bandwidth) : <span className="text-soft">not limited</span>) },
        { head: "Default block", cell: (i) => (i.quiet ? "not logged" : i.logKeyword ? `logged: ${String(i.logKeyword)}` : <span className="text-soft">logged</span>) },
      ]}
      fields={standardFields}
    />
  );
  const removal = leaving && <Removal collection="policies" name={leaving} noun="policy" onClose={() => setLeaving("")} onRemove={() => change((c) => void c.policies.splice(c.policies.findIndex((p) => p.name === leaving), 1))} />;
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
      onSave={(edited) => save(edited, isNew ? undefined : String(item.name))}
      back={(name) => openAt("/policies", "policies", name)}
    />
  );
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
      <PageHead title="Policies" about="What may pass between each pair of zones, and what happens to it. The first match from the top decides. Each pair ends with a block.">
        {onFirewall && (
          <Link to="/troubleshoot" className="no-underline!">
            <Button tabIndex={-1}>
              <Stethoscope size={16} /> Test a connection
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
            { value: "servers", label: "Servers" },
            { value: "addresses", label: "Address translation" },
            { value: "way", label: "Way out" },
            { value: "checks", label: "Checks" },
          ]}
        />
        <select aria-label="From zone" className="field w-auto!" value={zones.from} onChange={(e) => setZones({ ...zones, from: e.target.value })}>
          <option value="">From any zone</option>
          {config.zones.map((z) => (
            <option key={z.name} value={z.name}>
              From {z.name}
            </option>
          ))}
        </select>
        <select aria-label="To zone" className="field w-auto!" value={zones.to} onChange={(e) => setZones({ ...zones, to: e.target.value })}>
          <option value="">To any zone</option>
          {config.zones.map((z) => (
            <option key={z.name} value={z.name}>
              To {z.name}
            </option>
          ))}
          <option value="firewall">To this firewall</option>
        </select>
        <input aria-label="Search policies" type="search" className="field min-w-48 flex-1" placeholder="Name, address, server, check" value={search} onChange={(e) => setSearch(e.target.value)} />
      </div>
      <Panel>
        <Table filtered head={["Name", "Source", "Destination", "Service or app", "Action", "Then", ...(onFirewall ? ["Matches"] : []), ""]} empty={narrowed ? "Nothing matches." : "No zones yet. Add them on the page Zones, and each pair shows here."}>
          {groups.map((g) => {
            const pair = `${title(g.from, "any zone")} → ${title(g.to, g.from ? "its servers" : "any zone")}`;
            const real = !!g.from && !!g.to;
            const fold = folded.includes(g.key);
            const head = (
              <button type="button" aria-expanded={!fold} disabled={!g.all.length} className="flex min-w-0 items-center gap-x-2 text-left font-medium text-ink" onClick={() => setFolded(fold ? folded.filter((f) => f !== g.key) : [...folded, g.key])}>
                <ChevronDown size={16} aria-hidden className={`${fold ? "-rotate-90" : ""} ${g.all.length ? "" : "invisible"}`} />
                {pair}
              </button>
            );
            const buttons = operate && (
              <span className="ml-auto flex shrink-0 items-center">
                {real && g.to !== "firewall" && (
                  <Button look="quiet" className="py-1!" aria-label={`Standard from ${g.from} to ${g.to}`} onClick={() => openStandard(g.from, g.to)}>
                    Standard
                  </Button>
                )}
                <Button look="quiet" className="py-1!" aria-label={`Add policy: ${pair}`} onClick={() => add({ from: g.from, to: g.to })}>
                  <Plus size={16} /> Add
                </Button>
              </span>
            );
            const opened = g.to === "firewall" && access(g.from).length > 0 && (
              <span className="flex flex-wrap items-center gap-2">
                <Tag tone="good">allow</Tag> {access(g.from).join(", ")}
                <Link className="text-xs text-link" to={openAt("/zones", "zones", g.from)} state={{ back: { to: "/policies", label: "Policies" } }}>
                  set in the zone
                </Link>
              </span>
            );
            // A pair without policies takes one line, with its block in it.
            if (g.all.length === 0)
              return (
                <tr key={g.key} data-group={g.key}>
                  <td colSpan={span} className="bg-raised py-1!">
                    <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
                      <span className="min-w-52">{head}</span>
                      {opened}
                      <Blocked a={g.from} b={g.to} />
                      <Standards a={g.from} b={g.to} />
                      {buttons}
                    </div>
                  </td>
                </tr>
              );
            return (
              <Fragment key={g.key}>
                <tr data-group={g.key}>
                  <td colSpan={span} className="bg-raised py-1!">
                    <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
                      {head}
                      <span className="text-xs text-soft">
                        {real ? <Standards a={g.from} b={g.to} /> : g.from ? "The zone of the servers is not known" : "These also count for the pairs below, before their own policies"}
                      </span>
                      {fold && real && <Blocked a={g.from} b={g.to} />}
                      {buttons}
                    </div>
                  </td>
                </tr>
                {!fold &&
                  g.of.map((i) => {
                    const p = policies[i]!;
                    const central = managed(p.name);
                    const touched = changes.some((c) => samePath(c.path, ["policies", p.name]));
                    const set = p.action === "apply" ? config.ruleSets?.find((s) => s.name === p.ruleSet) : undefined;
                    const inside = set?.policies.filter((r) => (!r.from || r.from === p.from) && (!r.to || r.to === p.to)) ?? [];
                    const shut = closed.includes(p.name);
                    return (
                      <Fragment key={p.name}>
                        <tr data-order={i} data-policy={p.name} className={p.disabled ? "opacity-55" : ""}>
                          <Cell>
                            <div className="flex items-start gap-1.5">
                              {operate && !central && !narrowed && g.all.length > 1 && <Handle name={p.name} at={g.all.indexOf(i)} of={g.all} busy={edit.isPending} onMove={(to) => move(g.all, i, to)} />}
                              <div className="min-w-0">
                                <span className="font-medium">{p.name}</span>
                                {touched && (
                                  <span className="ml-2">
                                    <Tag tone="warn">edited</Tag>
                                  </span>
                                )}
                                {p.disabled && <span className="ml-2 text-xs">turned off</span>}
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
                            <PolicyCells p={p} config={config} servers={serversOf(p.name)} />
                          )}
                          {onFirewall && <Cell className="tabular-nums">{p.action === "apply" ? "" : uses(p.name)}</Cell>}
                          <Cell className="w-0 py-1">
                            <div className={operate && !central ? "flex justify-end" : "hidden"}>
                              <IconButton label={`Edit ${p.name}`} onClick={() => setOpen({ item: p as unknown as Item, isNew: false })}>
                                <Pencil size={16} />
                              </IconButton>
                              <IconButton label={`Delete ${p.name}`} disabled={edit.isPending} onClick={() => setLeaving(p.name)}>
                                <Trash2 size={16} />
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
                  })}
                {!fold && real && (
                  <tr data-block={g.key}>
                    <td colSpan={span} className="py-1.5! shadow-[inset_3px_0_0_var(--az-bad-strong)]">
                      <div className="flex flex-wrap items-center gap-x-6 gap-y-1 pl-6">
                        {opened}
                        <Blocked a={g.from} b={g.to} />
                      </div>
                    </td>
                  </tr>
                )}
              </Fragment>
            );
          })}
        </Table>
        <p role="status" className="sr-only">
          {said}
        </p>
      </Panel>
      <p className="mt-3 text-xs text-soft">The block at the end of each pair cannot be changed or removed. Only its log can be turned off. Services that you turn on elsewhere, such as DHCP or a VPN, open what they need on this firewall by themselves.</p>
      {standards}
      {removal}
      {open && dialog(open.item, open.isNew, () => setOpen(null))}
      {standard && (
        <Editor
          title={`Standard: ${title(String(standard.from ?? ""), "any zone")} → ${String(standard.to)}`}
          fields={standardFields}
          initial={standard}
          config={config}
          problems={problems}
          path={newStandard ? [] : ["standards", String(standard.name)]}
          keyField="name"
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
