import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Bug, Check as CheckIcon, Clapperboard, Dices, Fish, Gamepad2, HeartHandshake, type LucideIcon, Megaphone, MessagesSquare, Newspaper, Pickaxe, Pill, RefreshCw, Sprout, Trash2, VenetianMask } from "lucide-react";
import { useContext, useEffect, useState } from "react";
import { Link } from "react-router";
import { client, type Config, samePath, take, useAction, useDraft, useEdit, useRights, useStatus } from "../api";
import { CollectionPage, Words } from "../collection";
import { Feature, turn } from "../feature";
import type { Field, Item } from "../form";
import { Making, making } from "../making";
import { fixedObjects } from "../objects";
import type { components } from "../schema";
import { live as onFirewall, scope } from "../scope";
import { Button, Cell, Check, Choice, Dialog, IconButton, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { descriptionField, nameColumn } from "./collections";
import { Section } from "./system";

type Filter = NonNullable<Config["dnsFilter"]>;
type Suspicious = NonNullable<Filter["suspicious"]>;
type Lists = components["schemas"]["DnsListsStatus"];
type Mode = "off" | "everyone" | "groups";

const filterOf = (c: Config) => (c.dnsFilter ??= {} as Filter);

/** The kinds of names. Their lists only show while the filter runs. */
export const categories: Record<string, { label: string; about: string; icon: LucideIcon; /** Its usual lists have one that is only free for non-commercial use. */ terms?: boolean }> = {
  malware: { label: "Malware", about: "Sites that spread harmful programs or control infected devices", icon: Bug, terms: true },
  phishing: { label: "Phishing and fraud", about: "Fake shops, and sites that steal passwords", icon: Fish },
  "ads-tracking": { label: "Advertising and tracking", about: "Ads, and services that follow people across websites", icon: Megaphone, terms: true },
  adult: { label: "Adult", about: "Pornography and other content for adults", icon: VenetianMask, terms: true },
  gambling: { label: "Gambling", about: "Casinos, betting and lotteries", icon: Dices },
  social: { label: "Social media", about: "Facebook, Instagram, TikTok and others", icon: MessagesSquare },
  "crypto-mining": { label: "Crypto mining", about: "Sites that let your devices earn money for others", icon: Pickaxe },
  piracy: { label: "Piracy", about: "Illegal copies of films, music and programs", icon: Clapperboard },
  drugs: { label: "Drugs", about: "Shops and sites about illegal drugs", icon: Pill },
  "fake-news": { label: "Fake news", about: "Sites that are known for false stories", icon: Newspaper },
  dating: { label: "Dating", about: "Dating websites and apps", icon: HeartHandshake },
  games: { label: "Games", about: "Online games and their shops", icon: Gamepad2 },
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
  return s ? <Tag tone={s.filtering ? "good" : s.enabled ? "warn" : "plain"}>{s.filtering ? "filtering" : s.enabled ? "not filtering" : "off"}</Tag> : null;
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
        {off} <Link to="/dns-filtering">Turn on DNS filtering</Link>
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
      <div className="space-y-5">
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        {!live ? (
          <p className="text-sm text-soft">{now?.sources?.length ? `Chosen: ${now.sources.join(", ")}. ` : "It uses the usual lists. "}The lists show here while the filter runs.</p>
        ) : (
          <>
            {now && (
              <Choice
                label="Which lists"
                value={chosen ? "own" : "usual"}
                disabled={!operate}
                options={[
                  { value: "usual", label: "The usual lists" },
                  { value: "own", label: "Choose them" },
                ]}
                onChange={(v) => setChosen(v === "usual" ? null : used)}
              />
            )}
            <div className="overflow-hidden rounded-lg border border-line">
              <Table head={["List", "Names", "Terms", ""]} empty="This category has no lists.">
                {live.lists.map((l) => (
                  <tr key={l.name}>
                    <Cell>
                      {chosen ? (
                        <Check checked={chosen.includes(l.name)} disabled={!operate} onChange={(e) => setChosen(e.target.checked ? [...chosen, l.name] : chosen.filter((x) => x !== l.name))}>
                          {l.title}
                        </Check>
                      ) : (
                        <span className="flex items-center gap-2">
                          {l.title} {l.used && <Tag tone="good">used</Tag>}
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
        <div className="flex justify-end gap-2 border-t border-line pt-5">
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
      <div className="mt-5 flex justify-end gap-2 border-t border-line pt-5">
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
    <Panel title="What to block" part="dnsFilter">
      <div className="space-y-4 p-4" data-field="categories">
        <p className="text-sm text-soft">
          Groups means only the <Link to="/dns-groups">device groups</Link> that name the category. Click the number of names to see or choose the lists behind it.
        </p>
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        <ul className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {Object.entries(categories).map(([name, c]) => {
            const mode = modeOf(name);
            const state = lists?.categories.find((x) => x.name === name);
            const used = state?.lists.filter((l) => l.used) ?? [];
            const failed = used.filter((l) => l.error).length;
            return (
              <li key={name} data-field={name} className={`flex flex-col rounded-lg border p-3.5 ${mode === "off" ? "border-line" : "border-line-strong bg-raised"}`}>
                <p className="flex items-center gap-2.5 font-medium">
                  <c.icon size={17} aria-hidden className={mode === "off" ? "text-soft" : "text-accent"} /> {c.label}
                </p>
                <p className="mt-1 mb-3 flex-1 text-xs text-soft">{c.about}</p>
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
          <li className={`flex flex-col rounded-lg border p-3.5 ${newest ? "border-line-strong bg-raised" : "border-line"}`}>
            <p className="flex items-center gap-2.5 font-medium">
              <Sprout size={17} aria-hidden className={newest ? "text-accent" : "text-soft"} /> New domains
            </p>
            <p className="mt-1 mb-3 flex-1 text-xs text-soft">Registered in the last seven days, as attacks often use them. It also stops new websites that are harmless, and takes about 200 MB of memory</p>
            <div className="flex">
              <Choice
                label="Block New domains"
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
    label: "When a device does this",
    type: "choice",
    none: "Send an alert",
    options: () => [
      { value: "block", label: "Send an alert and stop the domain" },
      { value: "off", label: "Do not look for it" },
    ],
    help: "Stopping a domain works for everybody, and only for tunnels. Random names lead nowhere already. Protection › Quarantine can also cut the device off",
  },
  { key: "suspicious.hours", label: "Hours that a domain stays stopped", type: "number", placeholder: "24", help: "After the last such question", show: (i) => i["suspicious.action"] === "block" },
  { key: "suspicious.ignore", label: "Never suspicious", type: "list", placeholder: "example.com", help: "Domains of programs that need many names, such as a virus scanner", show: (i) => i["suspicious.action"] !== "off" },
];

/** Devices that no list would find. */
function Finds() {
  const found = useQuery({ queryKey: ["dns-finds"], queryFn: () => take(client.GET("/status/dns-finds")), refetchInterval: 10000 });
  const forget = useAction((f: { device: string; domain?: string }) => take(client.DELETE("/status/dns-finds", { params: { query: f } })));
  const edit = useEdit();
  const { operate } = useRights();
  const error = found.error ?? forget.error ?? edit.error;
  return (
    <Panel title="Suspicious devices in the last month">
      {error && <Notice tone="bad">{error.message}</Notice>}
      <Table sorts head={["Device", "What it did", "Last", ""]} empty="No device did anything suspicious.">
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
                      <CheckIcon size={16} /> Never suspicious
                    </Button>
                  )}
                  <IconButton label={f.stoppedUntil ? `Forget this and answer ${f.domain} again` : "Forget this"} onClick={() => forget.mutate({ device: f.device, domain: f.domain })}>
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
  { key: "allow", label: "Never block", type: "list", placeholder: "example.com", help: "These names and all below them, whatever a list says" },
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
  { key: "intercept", label: "Also answer devices that ask another DNS server", type: "check", help: "This does not catch encrypted DNS" },
  { key: "acceptTerms", label: "Use lists that are only free for non-commercial use", type: "check", help: "Some categories need it" },
];

const safeSearch: Field[] = [
  { key: "safeSearch.google", label: "Google without explicit results", type: "check" },
  { key: "safeSearch.bing", label: "Bing without explicit results", type: "check" },
  { key: "safeSearch.duckduckgo", label: "DuckDuckGo without explicit results", type: "check" },
  {
    key: "safeSearch.youtube",
    label: "YouTube",
    type: "choice",
    none: "No restriction",
    options: () => [
      { value: "moderate", label: "Moderate restriction" },
      { value: "strict", label: "Strict restriction" },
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
      title="Your own lists"
      about="Lists from the internet, such as those that are made for Pi-hole or AdGuard. They count for everyone. Device groups only use those that they name."
      noun="list"
      empty="No lists of your own. The categories above do not need any."
      fresh={() => ({ name: "", kind: "block", url: "" })}
      columns={[
        {
          head: "Name",
          cell: (i) => (
            <>
              <p className="flex items-center gap-2 font-medium">
                {String(i.name)} {i.disabled ? <Tag>off</Tag> : null}
              </p>
              <p className="max-w-lg text-xs break-all text-soft">{String(i.url)}</p>
            </>
          ),
        },
        { head: "Its names are", cell: (i) => <Tag tone={i.kind === "allow" ? "good" : "bad"}>{i.kind === "allow" ? "never blocked" : "blocked"}</Tag> },
        { head: "Downloaded", live: true, cell: (i) => <ListState name={String(i.name)} /> },
        { head: "", live: true, cell: (i) => <ListRefresh name={String(i.name)} /> },
      ]}
      fields={[
        { key: "name", label: "Name", placeholder: "Work" },
        {
          key: "kind",
          label: "Its names are",
          type: "choice",
          options: () => [
            { value: "block", label: "Blocked" },
            { value: "allow", label: "Never blocked" },
          ],
        },
        { key: "url", label: "Web address", placeholder: "https://example.com/names.txt", help: "A text file with one name on each line, or in the format of hosts files or AdGuard" },
        { key: "refreshMinutes", label: "Minutes between downloads", type: "number", placeholder: "1440, so once a day" },
        { key: "disabled", label: "Turn off without deleting", type: "check" },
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
      <PageHead title="DNS filtering" about="Blocks the names of advertising, malware and other sites for every device that asks this firewall, as Pi-hole and AdGuard Home do. Nexora does the work.">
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
          { value: "off", label: "Off", about: "Every name is answered. The filter does not run and uses no memory." },
          { value: "on", label: "On", about: "Each name is checked before the firewall answers. It takes about 120 MB of memory, and Kubernetes 700 MB for all modules together." },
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
          <p className="text-sm text-soft">Filters for the zones {asking.join(", ")}, which may ask this firewall for names.</p>
        ) : null}
      </Feature>
      <div className="space-y-6">
        <Categories config={config} />
        <Section part={{ key: "dnsFilter", title: "Exceptions and answers", fields: exceptions }} config={config} look="plain" />
        <Section part={{ key: "dnsFilter", title: "Safe search", about: "For everyone. A device group has its own choice.", fields: safeSearch }} config={config} look="plain" />
        <OwnLists />
        <Section part={{ key: "dnsFilter", title: "Suspicious questions", about: "Finds devices that hide data in DNS, and malware that tries many random names. No list knows these.", fields: suspicious }} config={config} look="plain" />
        {s?.enabled && <Finds />}
        {scope.kind === "own" && s?.screens && (
          <p className="text-sm text-soft">
            Nexora also has <a href="/dns-filter/" target="_blank" rel="noreferrer">screens of its own</a>, for what these pages do not show. A change there works at once, without a commit, and is saved as its own version.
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
      about="Devices with rules of their own, such as those of children or guests. For a device in a group, only the categories and lists of the group count, and not those for everyone."
      noun="device group"
      empty="No groups. The rules for everyone count for each device."
      fresh={() => ({ name: "", networks: [] })}
      columns={[
        nameColumn,
        { head: "Devices", cell: (i) => <Words of={i.networks} /> },
        { head: "Blocks", cell: (i) => <Words of={[...((i.categories as string[] | undefined) ?? []).map(categoryName), ...((i.lists as string[] | undefined) ?? [])]} any="nothing" /> },
        { head: "Never blocks", cell: (i) => <Words of={i.allow} /> },
        { head: "Safe search", cell: (i) => <Words of={searches(i)} any="off" /> },
      ]}
      fields={[
        { key: "name", label: "Name", placeholder: "Children" },
        descriptionField,
        { key: "networks", label: "Devices and networks", net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "192.168.1.32/28", help: "A device can only be in one group. The most exact address counts" },
        {
          key: "categories",
          label: "Block these categories",
          type: "list",
          only: true,
          any: "None",
          // One that is off everywhere cannot be named.
          options: (c) => categoryOptions().filter((o) => scope.kind === "shared" || c.dnsFilter?.categories?.some((x) => x.name === o.value)),
          help: "A category that is missing here is off. Turn it on for groups on the page DNS filtering first",
        },
        { key: "lists", label: "Use these lists of your own", type: "list", only: true, any: "None", options: ownLists },
        { key: "allow", label: "Never block", type: "list", placeholder: "example.com", help: "Besides the names that are never blocked for anyone" },
        ...safeSearch,
      ]}
    >
      {!making && config && !config.dnsFilter?.enabled && (
        <div className="mt-4">
          <Notice tone="info">
            Groups only count while the filter is on. <Link to="/dns-filtering">Turn on DNS filtering</Link>
          </Notice>
        </div>
      )}
    </CollectionPage>
  );
}
