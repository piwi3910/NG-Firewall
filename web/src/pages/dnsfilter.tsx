import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Bug, Check as CheckIcon, Clapperboard, Dices, Fish, Gamepad2, HeartHandshake, type LucideIcon, Megaphone, MessagesSquare, Newspaper, Pickaxe, Pill, RefreshCw, Sprout, Trash2, VenetianMask } from "lucide-react";
import { useContext, useEffect, useState } from "react";
import { Link } from "react-router";
import { client, type Config, samePath, take, useAction, useDraft, useEdit, useRights, useStatus } from "../api";
import { CollectionPage, Words } from "../collection";
import { Feature, turn } from "../feature";
import type { Field, Item } from "../form";
import { domainLists } from "../known";
import { Making, making } from "../making";
import { fixedObjects } from "../objects";
import type { components } from "../schema";
import { live as onFirewall, scope } from "../scope";
import { Button, Cell, Check, Choice, Dialog, IconButton, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { descriptionField, nameColumn } from "./collections";
import { Section } from "./system";
import { type About, Help } from "../help";
import { texts } from "../texts/dnsfilter";

type Filter = NonNullable<Config["dnsFilter"]>;
type Suspicious = NonNullable<Filter["suspicious"]>;
type Lists = components["schemas"]["DnsListsStatus"];
type Mode = "off" | "everyone" | "groups";

const filterOf = (c: Config) => (c.dnsFilter ??= {} as Filter);

/** The kinds of names. Their lists only show while the filter runs. */
export const categories: Record<string, { label: string; about: About; icon: LucideIcon; /** Its usual lists have one that is only free for non-commercial use. */ terms?: boolean }> = {
  malware: { label: "Malware", about: texts.malware, icon: Bug, terms: true },
  phishing: { label: "Phishing", about: texts.phishing, icon: Fish },
  "ads-tracking": { label: "Ads and trackers", about: texts.adsAndTrackers, icon: Megaphone, terms: true },
  adult: { label: "Adult", about: texts.adult, icon: VenetianMask, terms: true },
  gambling: { label: "Gambling", about: texts.gambling, icon: Dices },
  social: { label: "Social media", about: texts.socialMedia, icon: MessagesSquare },
  "crypto-mining": { label: "Cryptomining", about: texts.cryptomining, icon: Pickaxe },
  piracy: { label: "Piracy", about: texts.piracy, icon: Clapperboard },
  drugs: { label: "Drugs", about: texts.drugs, icon: Pill },
  "fake-news": { label: "Fake news", about: texts.fakeNews, icon: Newspaper },
  dating: { label: "Dating", about: texts.dating, icon: HeartHandshake },
  games: { label: "Games", about: texts.games, icon: Gamepad2 },
};
export const categoryName = (key: string) => categories[key]?.label ?? key;
const categoryOptions = () => Object.entries(categories).map(([value, c]) => ({ value, label: c.label }));

// One of the lists in Nexora, offered here because attacks often use new domains.
const fresh = { name: "Domains registered in the last 7 days", kind: "block" as const, url: "https://cdn.jsdelivr.net/gh/hagezi/nrd@latest/domains/nrd7.txt" };

export const useFilter = () => useQuery({ queryKey: ["dns-filter"], queryFn: () => take(client.GET("/status/dns-filter")), refetchInterval: 5000, enabled: onFirewall });
/** How the lists are. It only answers while the filter runs. */
const useLists = () => {
  const on = useFilter().data?.screens;
  return useQuery({ queryKey: ["dns-filter-lists"], queryFn: () => take(client.GET("/status/dns-filter/lists")), refetchInterval: 15_000, enabled: Boolean(on), retry: false });
};

export function FilterState() {
  const s = useFilter().data;
  return s ? <Tag tone={s.filtering ? "good" : s.enabled ? "warn" : "plain"}>{s.filtering ? "filtering" : s.enabled ? "inactive" : "off"}</Tag> : null;
}

/** What a page about the filter says while the filter is off or does not work. */
export function FilterNotice({ off }: { off?: string }) {
  const f = useFilter();
  const s = f.data;
  if (f.error) return <Notice tone="bad">{f.error.message}</Notice>;
  if (!s) return null;
  if (!s.enabled)
    return off ? (
      <Notice tone="info">
        {off} <Link to="/dns-filtering">Enable DNS filtering</Link>
      </Notice>
    ) : null;
  if (s.error) return <Notice tone="bad">{s.error}</Notice>;
  return s.filtering ? null : <Notice tone="warn">The filter is starting. Until then, devices get answers without it.</Notice>;
}

const count = (n: number) => `${n.toLocaleString()} names`;

/** How the download of a list went. */
function Downloaded({ list }: { list?: Lists["lists"][number] }) {
  if (!list) return <span className="text-soft">—</span>;
  return (
    <>
      <p className="whitespace-nowrap">{list.updated ? count(list.entries) : "not downloaded yet"}</p>
      {list.updated && <p className="text-xs whitespace-nowrap text-soft">{when(list.updated)}</p>}
      {list.error && <p className="max-w-xs text-xs break-words text-bad">{list.error}</p>}
    </>
  );
}

function Refresh({ name, title, known }: { name: string; title: string; known: boolean }) {
  const lists = useLists();
  const { operate } = useRights();
  const refresh = useAction(() => take(client.POST("/status/dns-filter/lists/{name}/refresh", { params: { path: { name } } })).then(() => lists.refetch()));
  if (!operate || !known) return null;
  return (
    <>
      <IconButton label={`Download ${title} now`} disabled={refresh.isPending} onClick={() => refresh.mutate(undefined)}>
        <RefreshCw size={16} className={refresh.isPending ? "animate-spin" : ""} />
      </IconButton>
      {refresh.error && <p className="max-w-40 text-xs text-bad">{refresh.error.message}</p>}
    </>
  );
}

/** The lists of a category, to see how they are and to choose others. */
function Sources({ name, config, onClose }: { name: string; config: Config; onClose: () => void }) {
  const live = useLists().data?.categories.find((c) => c.name === name);
  const edit = useEdit();
  const { operate } = useRights();
  const now = config.dnsFilter?.categories?.find((c) => c.name === name);
  const [chosen, setChosen] = useState<string[] | null>(now?.sources?.length ? now.sources : null);
  const [terms, setTerms] = useState(Boolean(config.dnsFilter?.acceptTerms));
  const used = live?.lists.filter((l) => l.used).map((l) => l.name) ?? [];
  const needs = !terms && Boolean(chosen ? live?.lists.some((l) => l.notCommercial && chosen.includes(l.name)) : categories[name]?.terms);
  const save = () =>
    edit.mutate(
      (c) => {
        const d = filterOf(c);
        const entry = d.categories?.find((x) => x.name === name);
        if (entry) entry.sources = chosen?.length ? chosen : undefined;
        if (terms) d.acceptTerms = true;
      },
      { onSuccess: onClose },
    );
  return (
    <Dialog wide title={`Lists for ${categoryName(name)}`} onClose={onClose}>
      <div className="space-y-4">
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        {!live ? (
          <p className="text-sm text-soft">{now?.sources?.length ? `Chosen: ${now.sources.join(", ")}. ` : "Default lists. "}Lists are available while the filter is running.</p>
        ) : (
          <>
            {now && (
              <Choice
                label="Blocklist sources"
                value={chosen ? "own" : "usual"}
                disabled={!operate}
                options={[
                  { value: "usual", label: "Default lists" },
                  { value: "own", label: "Custom selection" },
                ]}
                onChange={(v) => setChosen(v === "usual" ? null : used)}
              />
            )}
            <div className="overflow-hidden rounded-lg border border-line">
              <Table head={["List", "Domains", "Terms", ""]} empty="This category has no lists.">
                {live.lists.map((l) => (
                  <tr key={l.name}>
                    <Cell>
                      {chosen ? (
                        <Check checked={chosen.includes(l.name)} disabled={!operate} onChange={(e) => setChosen(e.target.checked ? [...chosen, l.name] : chosen.filter((x) => x !== l.name))}>
                          {l.title}
                        </Check>
                      ) : (
                        <span className="flex items-center gap-2">
                          {l.title} {l.used && <Tag tone="good">active</Tag>}
                        </span>
                      )}
                      {l.credit && <p className="mt-1 max-w-md text-xs text-soft">{l.credit}</p>}
                    </Cell>
                    <Cell>{l.used ? <Downloaded list={l} /> : <span className="text-soft">—</span>}</Cell>
                    <Cell>
                      {l.licenseUrl ? (
                        <a href={l.licenseUrl} target="_blank" rel="noreferrer">
                          {l.license || "License"}
                        </a>
                      ) : (
                        l.license
                      )}
                      {l.notCommercial && <p className="text-xs text-warn">only for non-commercial use</p>}
                    </Cell>
                    <Cell className="w-0">{l.used && <Refresh name={l.name} title={l.title} known />}</Cell>
                  </tr>
                ))}
              </Table>
            </div>
          </>
        )}
        {needs && (
          <Notice tone="warn">
            <p className="mb-2">One of these lists is only free for non-commercial use. Accept this, or choose the lists without it.</p>
            <Check checked={terms} disabled={!operate} onChange={(e) => setTerms(e.target.checked)}>
              This network is not used commercially, or has permission
            </Check>
          </Notice>
        )}
        <div className="flex justify-end gap-2 border-t border-line pt-4">
          <Button onClick={onClose}>{now && live ? "Cancel" : "Close"}</Button>
          {now && live && (
            <Button look="main" disabled={!operate || edit.isPending || needs || chosen?.length === 0} onClick={save}>
              Save to draft
            </Button>
          )}
        </div>
      </div>
    </Dialog>
  );
}

/** Asks before a list is used that is not free for everybody. */
function Terms({ name, onClose, onAccept }: { name: string; onClose: () => void; onAccept: () => void }) {
  return (
    <Dialog title={`Block ${categoryName(name).toLowerCase()}`} onClose={onClose}>
      <p className="text-sm">One of the usual lists of this category is only free for non-commercial use, such as at home. A company needs permission from its maker, or chooses other lists afterwards.</p>
      <div className="mt-4 flex justify-end gap-2 border-t border-line pt-4">
        <Button onClick={onClose}>Cancel</Button>
        <Button look="main" onClick={onAccept}>
          Accept and block
        </Button>
      </div>
    </Dialog>
  );
}

function Categories({ config }: { config: Config }) {
  const edit = useEdit();
  const { operate } = useRights();
  const { data: draft } = useDraft();
  const lists = useLists().data;
  const [open, setOpen] = useState("");
  const [asking, setAsking] = useState<{ name: string; mode: Mode } | null>(null);
  const filter = config.dnsFilter;
  const set = (name: string, mode: Mode, accept = false) =>
    edit.mutate((c) => {
      const d = filterOf(c);
      const others = (d.categories ?? []).filter((x) => x.name !== name);
      const old = d.categories?.find((x) => x.name === name);
      d.categories = mode === "off" ? others : [...others, { ...old, name, for: mode }];
      if (accept) d.acceptTerms = true;
    });
  const modeOf = (name: string): Mode => filter?.categories?.find((x) => x.name === name)?.for ?? "off";
  const choose = (name: string, mode: Mode) => (mode !== "off" && modeOf(name) === "off" && categories[name]?.terms && !filter?.acceptTerms ? setAsking({ name, mode }) : set(name, mode));
  const newest = filter?.lists?.find((l) => l.url === fresh.url && !l.disabled);
  const wrong = (path: string[]) => draft?.problems.filter((p) => samePath(p.path, ["dnsFilter", ...path])) ?? [];
  const options: { value: Mode; label: string }[] = [
    { value: "off", label: "Off" },
    { value: "everyone", label: "Everyone" },
    { value: "groups", label: "Groups" },
  ];
  return (
    <Panel title="Blocked categories" about={{ doc: "dns-filtering", text: "Domain categories to block:\n- Off: not blocked\n- Everyone: blocked for all clients without a device group, and for groups that name it\n- Groups: blocked only for the device groups that name it\n\nSelect the number of domains to see the lists behind a category and to choose others." }} part="dnsFilter">
      <div className="space-y-4 p-4" data-field="categories">
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        <ul className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
          {Object.entries(categories).map(([name, c]) => {
            const mode = modeOf(name);
            const state = lists?.categories.find((x) => x.name === name);
            const used = state?.lists.filter((l) => l.used) ?? [];
            const failed = used.filter((l) => l.error).length;
            return (
              <li key={name} data-field={name} className={`flex flex-col rounded-lg border px-3 py-2.5 ${mode === "off" ? "border-line" : "border-line-strong bg-raised"}`}>
                <p className="flex items-center gap-2.5 font-medium">
                  <c.icon size={17} aria-hidden className={mode === "off" ? "text-soft" : "text-accent"} /> {c.label} <Help title={c.label} about={c.about} />
                </p>
                <span className="mb-2 flex-1" />
                {wrong(["categories", name]).map((p) => (
                  <p key={p.message} className="mb-2 text-xs text-bad">
                    {p.message}
                  </p>
                ))}
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Choice label={`Block ${c.label}`} value={mode} disabled={!operate || edit.isPending} options={options} onChange={(v) => v !== mode && choose(name, v)} />
                  <button type="button" aria-label={`Lists for ${c.label}`} className="text-xs text-link hover:underline" onClick={() => setOpen(name)}>
                    {failed ? <span className="text-bad">{failed === 1 ? "1 list failed" : `${failed} lists failed`}</span> : mode !== "off" && used.length ? count(used.reduce((a, l) => a + l.entries, 0)) : "Lists"}
                  </button>
                </div>
              </li>
            );
          })}
          <li className={`flex flex-col rounded-lg border px-3 py-2.5 ${newest ? "border-line-strong bg-raised" : "border-line"}`}>
            <p className="flex items-center gap-2.5 font-medium">
              <Sprout size={17} aria-hidden className={newest ? "text-accent" : "text-soft"} /> Newly registered domains (NRD) <Help title="Newly registered domains (NRD)" about={{ doc: "dns-filtering#new-domains", text: "Domains that were registered in the last seven days. Phishing and malware campaigns often use them. New legitimate websites are blocked too. Needs about 200 MB of memory." }} />
            </p>
            <span className="mb-2 flex-1" />
            <div className="flex">
              <Choice
                label="Block newly registered domains"
                value={newest ? "everyone" : "off"}
                disabled={!operate || edit.isPending}
                options={options.slice(0, 2)}
                onChange={(v) =>
                  v !== (newest ? "everyone" : "off") &&
                  edit.mutate((c) => {
                    const d = filterOf(c);
                    const others = (d.lists ?? []).filter((l) => l.url !== fresh.url);
                    d.lists = v === "off" ? others : [...others, fresh];
                  })
                }
              />
            </div>
          </li>
        </ul>
      </div>
      {open && <Sources name={open} config={config} onClose={() => setOpen("")} />}
      {asking && (
        <Terms
          name={asking.name}
          onClose={() => setAsking(null)}
          onAccept={() => {
            set(asking.name, asking.mode, true);
            setAsking(null);
          }}
        />
      )}
    </Panel>
  );
}

const suspicious: Field[] = [
  {
    key: "suspicious.action",
    label: "Action",
    type: "choice",
    none: "Alert",
    options: () => [
      { value: "block", label: "Alert and block the domain" },
      { value: "off", label: "Disabled" },
    ],
    help: texts.suspiciousAction,
  },
  { key: "suspicious.hours", label: "Block duration (hours)", type: "number", placeholder: "24", help: texts.suspiciousHours, show: (i) => i["suspicious.action"] === "block" },
  { key: "suspicious.ignore", label: "Detection exceptions", type: "list", placeholder: "example.com", options: domainLists, help: texts.suspiciousIgnore, show: (i) => i["suspicious.action"] !== "off" },
];

/** Devices that no list would find. */
function Finds() {
  const found = useQuery({ queryKey: ["dns-finds"], queryFn: () => take(client.GET("/status/dns-finds")), refetchInterval: 10000 });
  const forget = useAction((f: { device: string; domain?: string }) => take(client.DELETE("/status/dns-finds", { params: { query: f } })));
  const edit = useEdit();
  const { operate } = useRights();
  const error = found.error ?? forget.error ?? edit.error;
  return (
    <Panel title="Detections, last 30 days">
      {error && <Notice tone="bad">{error.message}</Notice>}
      <Table sorts head={["Device", "Detection", "Last seen", ""]} empty="No suspicious activity.">
        {(found.data ?? []).map((f) => (
          <tr key={`${f.device} ${f.domain}`}>
            <Cell className="font-mono">{f.device}</Cell>
            <Cell>
              <p>{f.domain ? `Asked for ${f.names} different names below ${f.domain} in ten minutes. It may hide data in them` : `Tried ${f.names} random domains that do not exist in ten minutes, as malware does`}</p>
              <p className="font-mono text-xs break-all text-soft">{f.samples[0]}</p>
              {f.stoppedUntil && <Tag tone="warn">{`Stopped until ${when(f.stoppedUntil)}`}</Tag>}
            </Cell>
            <Cell sort={f.last}>{when(f.last)}</Cell>
            <Cell>
              {operate && (
                <div className="flex justify-end gap-2">
                  {f.domain && (
                    <Button
                      disabled={edit.isPending}
                      onClick={() =>
                        edit.mutate((c) => {
                          const s = (filterOf(c).suspicious ??= {} as Suspicious);
                          s.ignore = [...new Set([...(s.ignore ?? []), f.domain as string])];
                        })
                      }
                    >
                      <CheckIcon size={16} /> Detection exceptions
                    </Button>
                  )}
                  <IconButton label={f.stoppedUntil ? `Forget this and answer ${f.domain} again` : "Dismiss"} onClick={() => forget.mutate({ device: f.device, domain: f.domain })}>
                    <Trash2 size={16} />
                  </IconButton>
                </div>
              )}
            </Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

const exceptions: Field[] = [
  { key: "allow", label: "Never block", type: "list", placeholder: "example.com", options: domainLists, help: texts.allow },
  {
    key: "answer",
    label: "Block response", help: texts.answer,
    type: "choice",
    none: "Null address (0.0.0.0, ::)",
    options: () => [
      { value: "no-such-name", label: "NXDOMAIN" },
      { value: "refused", label: "REFUSED" },
    ],
  },
  { key: "intercept", label: "Redirect external DNS queries (DNS interception)", type: "check", help: texts.intercept },
  { key: "acceptTerms", label: "Allow lists licensed for non-commercial use", type: "check", help: texts.acceptTerms },
];

const safeSearch: Field[] = [
  { key: "safeSearch.google", label: "Google SafeSearch", help: texts.safeSearchGoogle, type: "check" },
  { key: "safeSearch.bing", label: "Bing SafeSearch", help: texts.safeSearchBing, type: "check" },
  { key: "safeSearch.duckduckgo", label: "DuckDuckGo Safe Search", help: texts.safeSearchDuckduckgo, type: "check" },
  {
    key: "safeSearch.youtube",
    label: "YouTube Restricted Mode", help: texts.safeSearchYoutube,
    type: "choice",
    none: "Off",
    options: () => [
      { value: "moderate", label: "Moderate" },
      { value: "strict", label: "Strict" },
    ],
  },
];

const ListState = ({ name }: { name: string }) => <Downloaded list={useLists().data?.lists.find((l) => l.name === name)} />;
const ListRefresh = ({ name }: { name: string }) => <Refresh name={name} title={name} known={Boolean(useLists().data?.lists.some((l) => l.name === name && l.used))} />;

function OwnLists() {
  return (
    <CollectionPage
      part
      name="dnsFilter.lists"
      title="Custom lists"
      about={texts.customLists}
      noun="custom list"
      empty="No custom lists."
      fresh={() => ({ name: "", kind: "block", url: "" })}
      columns={[
        {
          head: "Name",
          cell: (i) => (
            <>
              <p className="flex items-center gap-2 font-medium">
                {String(i.name)}
              </p>
              <p className="max-w-lg text-xs break-all text-soft">{String(i.url)}</p>
            </>
          ),
        },
        { head: "Action", cell: (i) => <Tag tone={i.kind === "allow" ? "good" : "bad"}>{i.kind === "allow" ? "allowlist" : "blocked"}</Tag> },
        { head: "Downloaded", live: true, cell: (i) => <ListState name={String(i.name)} /> },
        { head: "", live: true, cell: (i) => <ListRefresh name={String(i.name)} /> },
      ]}
      fields={[
        { key: "name", label: "Name", help: texts.name, placeholder: "Work" },
        {
          key: "kind",
          label: "Action", help: texts.kind,
          type: "choice",
          options: () => [
            { value: "block", label: "Blocked" },
            { value: "allow", label: "Allowlist" },
          ],
        },
        { key: "url", label: "URL", placeholder: "https://example.com/names.txt", help: texts.url },
        { key: "refreshMinutes", label: "Update interval (minutes)", help: texts.refreshMinutes, type: "number", placeholder: "1440, so once a day" },
        { key: "disabled", label: "Disabled", type: "check" },
      ]}
    />
  );
}

// The screens of Nexora that open in their own tab. The firewall itself does
// what the others are for, such as its users.
const screens = "dashboard,query-log,resolution,filtering,filter-categories,policies,rpz,rewrites,dnssec,zones,catalog-zones,access-control,settings,audit,help";

export function DnsFiltering() {
  const draft = useDraft();
  const cache = useQueryClient();
  const version = useStatus().data?.version.version;
  useEffect(() => {
    try {
      localStorage.setItem("nexora-screens", screens);
    } catch {
      // It shows all its screens then.
    }
  }, []);
  // A change in the screens of Nexora is a new version of the configuration.
  useEffect(() => {
    void cache.invalidateQueries({ queryKey: ["draft"] });
    void cache.invalidateQueries({ queryKey: ["history"] });
  }, [cache, version]);
  const s = useFilter().data;
  const asked = useContext(Making);
  if (asked?.kind) return <OwnLists />;
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const filter = config.dnsFilter;
  const on = Boolean(filter?.enabled);
  const asking = config.zones.filter((z) => z.access?.includes("dns")).map((z) => z.name);
  const chosen = Boolean(filter?.categories?.length || filter?.lists?.length);
  return (
    <>
      <PageHead title="DNS filtering" about={texts.dnsFiltering}>
        <FilterState />
      </PageHead>
      <div className="mb-4 space-y-2 empty:hidden">
        <FilterNotice />
      </div>
      <Feature
        title="DNS filtering"
        part="dnsFilter"
        value={on ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: texts.off },
          { value: "on", label: "On", about: texts.on },
        ]}
        modules={["platform", "dns-filter"]}
        onChange={(c, v) => turn(c, "dnsFilter", v === "on")}
      >
        {on && asking.length === 0 && onFirewall ? (
          <Notice tone="warn">
            No zone may ask this firewall for names, so nothing is filtered. Give a <Link to="/zones">zone</Link> dns access.
          </Notice>
        ) : on && !chosen ? (
          <Notice tone="warn">Nothing is blocked yet. Choose below what to block.</Notice>
        ) : on && asking.length > 0 ? (
          <p className="text-sm text-soft">Active for the zones {asking.join(", ")}.</p>
        ) : null}
      </Feature>
      <div className="space-y-4">
        <Categories config={config} />
        <Section part={{ key: "dnsFilter", title: "Allowlist, blocklist and block response", fields: exceptions }} config={config} look="plain" />
        <Section part={{ key: "dnsFilter", title: "SafeSearch", about: texts.safeSearch, fields: safeSearch }} config={config} look="plain" />
        <OwnLists />
        <Section part={{ key: "dnsFilter", title: "DGA and DNS tunneling detection", about: texts.dgaAndDnsTunnelingDetection, fields: suspicious }} config={config} look="plain" />
        {s?.enabled && <Finds />}
        {scope.kind === "own" && s?.screens && (
          <p className="text-sm text-soft">
            <a href="/dns-filter/" target="_blank" rel="noreferrer">Open the Nexora console</a> <Help title="Nexora console" about={{ doc: "dns-filtering#good-to-know", text: "The web interface of Nexora, the DNS filter of this firewall, with settings that these pages do not show. A change there takes effect at once, without a commit, and is saved as a separate version in the history." }} />
          </p>
        )}
      </div>
    </>
  );
}

const ownLists = making((c) => (c.dnsFilter?.lists ?? []).map((l) => ({ value: l.name })), "dnsFilter.lists");

const searches = (i: Item) => {
  const s = (i.safeSearch ?? {}) as Record<string, unknown>;
  return [...(s.google ? ["Google"] : []), ...(s.bing ? ["Bing"] : []), ...(s.duckduckgo ? ["DuckDuckGo"] : []), ...(s.youtube ? [`YouTube, ${String(s.youtube)}`] : [])];
};

/** Devices with other rules than everyone. */
export function DnsGroups() {
  const making = useContext(Making);
  const config = useDraft().data?.config;
  return (
    <CollectionPage
      name="dnsFilter.groups"
      title="Device groups"
      about={texts.deviceGroups}
      noun="device group"
      empty="No device groups. The default rules apply to all devices."
      fresh={() => ({ name: "", networks: [] })}
      columns={[
        nameColumn,
        { head: "Devices", cell: (i) => <Words of={i.networks} /> },
        { head: "Blocked categories", cell: (i) => <Words of={[...((i.categories as string[] | undefined) ?? []).map(categoryName), ...((i.lists as string[] | undefined) ?? [])]} any="nothing" /> },
        { head: "Allowlist", cell: (i) => <Words of={i.allow} /> },
        { head: "SafeSearch", cell: (i) => <Words of={searches(i)} any="off" /> },
      ]}
      fields={[
        { key: "name", label: "Name", help: texts.name2, placeholder: "Guests" },
        descriptionField,
        { key: "networks", label: "Client addresses", net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "192.168.1.32/28", help: texts.networks },
        {
          key: "categories",
          label: "Blocked categories",
          type: "list",
          only: true,
          any: "None",
          // One that is off everywhere cannot be named.
          options: (c) => categoryOptions().filter((o) => scope.kind === "shared" || c.dnsFilter?.categories?.some((x) => x.name === o.value)),
          help: texts.categories,
        },
        { key: "lists", label: "Custom lists", help: texts.lists, type: "list", only: true, any: "None", options: ownLists },
        { key: "allow", label: "Never block", type: "list", placeholder: "example.com", options: domainLists, help: texts.allow2 },
        ...safeSearch,
      ]}
    >
      {!making && config && !config.dnsFilter?.enabled && (
        <div className="mt-4">
          <Notice tone="info">
            Groups only count while the filter is on. <Link to="/dns-filtering">Enable DNS filtering</Link>
          </Notice>
        </div>
      )}
    </CollectionPage>
  );
}
