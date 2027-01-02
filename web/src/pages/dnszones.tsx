import { useQuery } from "@tanstack/react-query";
import { KeyRound, List as ListIcon, Pencil, Plus, RefreshCw, Trash2 } from "lucide-react";
import { type ReactNode, useState } from "react";
import { client, type Config, samePath, take, useAction, useDraft, useEdit, useRights } from "../api";
import { Words } from "../collection";
import { Editor, type Field, type Item } from "../form";
import { Select } from "../picker";
import { bare, type Entry, readRecord, same, wholeName, writeRecord } from "../records";
import type { components } from "../schema";
import { Button, Cell, CopyButton, Dialog, IconButton, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { FilterNotice, FilterState, useFilter } from "./dnsfilter";
import { type About, Help } from "../help";
import { texts } from "../texts/dnszones";

// The configuration has all of this as one list. The name of an item says what it is, and its
// settings are JSON with the names of Nexora's API. Settings without an input here stay as they are.
type Hosted = components["schemas"]["DnsHosted"];
type State = components["schemas"]["DnsZoneStatus"];
type Settings = Record<string, unknown>;

const hostedOf = (c: Config) => (c.dnsFilter?.hosted ?? []) as Hosted[];
const settingsOf = (h: Hosted): Settings => {
  try {
    return (h.settings ? JSON.parse(h.settings) : {}) as Settings;
  } catch {
    return {};
  }
};
const nameIn = (h: Hosted) => h.name.split("/").slice(1).join("/");
const named = (c: Config, kind: string) => hostedOf(c).filter((h) => h.name.startsWith(`${kind}/`));
const given = (v: unknown) => v !== undefined && v !== null && v !== "" && v !== false && !(Array.isArray(v) && !v.length);

/** Names of keys and catalogs also stand in the settings of zones. */
function renamed(h: Hosted, kind: string, from: string, to: string): Hosted {
  const name = kind === "zone" && h.name.startsWith("view/") && same(h.name.split("/")[1], from) ? `view/${to}/${h.name.split("/")[2]}` : h.name;
  const keys = kind === "key" ? ["transfer_tsig_key", "tsig_key", "update_tsig_keys", "bound_tsig_keys"] : kind === "catalog" ? ["catalog_zone"] : [];
  if (!keys.length || !h.settings) return { ...h, name };
  const walk = (v: unknown, here: boolean): unknown =>
    Array.isArray(v) ? v.map((x) => walk(x, here)) : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x, keys.includes(k))])) : here && typeof v === "string" && same(v, from) ? to : v;
  return { ...h, name, settings: JSON.stringify(walk(settingsOf(h), false)) };
}

const useZones = () => {
  const on = Boolean(useFilter().data?.screens);
  return useQuery({ queryKey: ["dns-zones"], queryFn: () => take(client.GET("/status/dns-filter/zones")), refetchInterval: 10_000, enabled: on, retry: false });
};

type Column = { head: string; cell: (h: Hosted, s: Settings, config: Config) => ReactNode };

/** One kind of item, as a table with a dialog. */
function Hosts({ kind, of, title, about, noun, empty, columns, fields, fresh = {}, toForm, fromForm, actions }: {
  kind: string;
  title: string;
  about?: About;
  noun: string;
  /** Without it, a kind that few people need is only its heading until there is one. */
  empty?: string;
  columns: Column[];
  fields: Field[] | ((config: Config, adding: boolean) => Field[]);
  fresh?: Item | (() => Item);
  /** The list in propose.ts that says how a new one is named. None for names of domains. */
  of?: string;
  /** The inputs for an item, besides its name and settings. */
  toForm?: (h: Hosted, s: Settings) => Item;
  /** What the inputs mean. The settings it returns go over those there were. */
  fromForm?: (item: Item, old?: Hosted) => { name?: string; settings?: Settings; records?: string[]; file?: string; secret?: string };
  actions?: (h: Hosted, config: Config) => ReactNode;
}) {
  const draft = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const [open, setOpen] = useState<{ old?: Hosted; item: Item } | null>(null);
  if (!draft.data) return null;
  const { config, problems } = draft.data;
  const items = named(config, kind);
  const list = typeof fields === "function" ? fields(config, !open?.old) : fields;
  const change = (f: (l: Hosted[]) => Hosted[]) =>
    edit.mutateAsync((c) => {
      const d = (c.dnsFilter ??= {} as NonNullable<Config["dnsFilter"]>);
      const l = f([...((d.hosted ?? []) as Hosted[])]);
      d.hosted = l.length ? l : undefined;
    });
  const save = async (item: Item) => {
    const before = open?.old;
    await change((l) => {
      if (!before) return [...l, made(item)];
      // The entry as it is now: somebody may have changed its records since the dialog opened.
      const old = l.find((x) => x.name === before.name);
      if (!old) throw new Error(`${nameIn(before)} does not exist any more`);
      const h = made(item, old);
      const [was, is] = [nameIn(old), nameIn(h)];
      return l.map((x) => (x === old ? h : is === was ? x : renamed(x, kind, was, is)));
    });
  };
  const made = (item: Item, old?: Hosted): Hosted => {
    const made = fromForm?.(item, old) ?? { settings: item };
    const { name: _, ...rest } = { ...(made.settings ?? {}) };
    // What the form does not have stays.
    const settings = Object.fromEntries(Object.entries({ ...(old ? settingsOf(old) : {}), ...rest }).filter(([, v]) => given(v)));
    const name = made.name ?? bare(item.name);
    const h: Hosted = { ...old, name: `${kind}/${name}`, settings: Object.keys(settings).length ? JSON.stringify(settings) : undefined };
    for (const k of ["records", "file", "secret"] as const) if (k in made) Object.assign(h, { [k]: made[k] });
    return h;
  };
  return (
    <Panel
      title={title}
      about={about}
      actions={operate && (
        <Button onClick={() => setOpen({ item: { name: "", ...(typeof fresh === "function" ? fresh() : fresh) } })}>
          <Plus size={16} /> Add {noun}
        </Button>
      )}
    >
      {edit.error && !open && <Notice tone="bad">{edit.error.message}</Notice>}
      {(empty || items.length > 0) && <Table head={[...columns.map((c) => c.head), ""]} empty={empty ?? ""}>
        {items.map((h) => {
          const s = settingsOf(h);
          return (
            <tr key={h.name}>
              {columns.map((c, i) => (
                <Cell key={c.head}>
                  {c.cell(h, s, config)}
                  {i === 0 &&
                    problems
                      .filter((p) => samePath(p.path, ["dnsFilter", "hosted", h.name]))
                      .map((p) => (
                        <p key={p.message} className="mt-1 max-w-sm text-xs text-bad">
                          {p.message}
                        </p>
                      ))}
                </Cell>
              ))}
              <Cell className="w-0 py-1">
                <div className="flex items-center justify-end">
                  {actions?.(h, config)}
                  {operate && (
                    <>
                      <IconButton label={`Edit ${nameIn(h)}`} onClick={() => setOpen({ old: h, item: { ...s, name: nameIn(h), ...toForm?.(h, s) } })}>
                        <Pencil size={16} />
                      </IconButton>
                      <IconButton label={`Delete ${nameIn(h)}`} disabled={edit.isPending} onClick={() => void change((l) => l.filter((x) => x.name !== h.name && !(kind === "zone" && x.name.startsWith("view/") && same(x.name.split("/")[1], nameIn(h))))).catch(() => {})}>
                        <Trash2 size={16} />
                      </IconButton>
                    </>
                  )}
                </div>
              </Cell>
            </tr>
          );
        })}
      </Table>}
      {open && (
        <Editor
          title={open.old ? `Edit ${noun} ${nameIn(open.old)}` : `Add ${noun}`}
          fields={list}
          initial={open.item}
          config={config}
          problems={problems}
          path={open.old ? ["dnsFilter", "hosted", open.old.name] : []}
          keyField={list[0]?.key === "name" ? "name" : kind === "view" ? "view" : undefined}
          of={of}
          taken={items.filter((h) => h !== open.old && h.name !== open.old?.name).map(nameIn)}
          onClose={() => setOpen(null)}
          onSave={save}
        />
      )}
    </Panel>
  );
}

// ---- records ----

const recordTypes = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "PTR", "CAA", "DNAME", "SVCB", "HTTPS", "TLSA", "SSHFP", "NAPTR", "DS"];
const examples: Record<string, string> = { A: "192.0.2.10", AAAA: "2001:db8::10", CNAME: "www", MX: "10 mail", TXT: "v=spf1 -all", NS: "ns", SRV: "10 5 5060 sip", PTR: "nas.example.com", CAA: '0 issue "letsencrypt.org"' };

const most = 200; // rows in the dialog

/** All records of a zone or a view. */
function Records({ of, onClose }: { of: Hosted; onClose: () => void }) {
  const edit = useEdit();
  const { operate } = useRights();
  const zone = of.name.split("/")[1]!;
  const usual = Number(settingsOf(of).default_ttl) || 3600;
  // What is not touched stays as it is written.
  const [lines, setLines] = useState<string[]>(of.records ?? []);
  const blank: Entry = { name: "", type: "A", data: "" };
  const [now, setNow] = useState<Entry>(blank);
  const [at, setAt] = useState(-1);
  const [search, setSearch] = useState("");
  const all = lines.map((l, i) => ({ i, r: readRecord(l, zone) })).filter(({ i, r }) => i === at || !search || `${r.name} ${r.type} ${r.data}`.toLowerCase().includes(search.toLowerCase()));
  const ready = now.data.trim() && now.type;
  const take_ = () => {
    if (!ready) return;
    const line = writeRecord(now, zone, usual);
    setLines(at < 0 ? [line, ...lines] : lines.map((l, i) => (i === at ? line : l)));
    setNow({ ...blank, type: now.type });
    setAt(-1);
  };
  return (
    <Dialog about={{ doc: "dns-filtering#zones-of-your-own", text: "Resource records of this zone. A name without a trailing dot is relative to the zone, so `www` means `www` in the zone. With a dot at the end it is absolute.\n\nThe TTL is in seconds: how long resolvers may cache the answer." }} wide title={`Records of ${nameIn(of)}`} onClose={onClose}>
      <div className="space-y-4">
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        {operate && (
          <form
            className="grid items-end gap-2 sm:grid-cols-[1.2fr_7rem_2fr_6rem_auto]"
            onSubmit={(e) => {
              e.preventDefault();
              take_();
            }}
          >
            <label className="min-w-0 text-sm">
              <span className="mb-1.5 block text-ink-2">Name</span>
              <input className="field" value={now.name} placeholder="@ for the zone itself" autoComplete="off" onChange={(e) => setNow({ ...now, name: e.target.value })} />
            </label>
            <label className="min-w-0 text-sm">
              <span className="mb-1.5 block text-ink-2">Type</span>
              <Select value={now.type} onChange={(type) => setNow({ ...now, type })} options={[...new Set([...recordTypes, now.type])].map((t) => ({ value: t }))} />
            </label>
            <label className="min-w-0 text-sm">
              <span className="mb-1.5 block text-ink-2">Data</span>
              <input className="field" value={now.data} placeholder={examples[now.type]} autoComplete="off" onChange={(e) => setNow({ ...now, data: e.target.value })} />
            </label>
            <label className="min-w-0 text-sm">
              <span className="mb-1.5 block text-ink-2">TTL</span>
              <input className="field" type="number" min={0} value={now.ttl ?? ""} placeholder={String(usual)} onChange={(e) => setNow({ ...now, ttl: e.target.value === "" ? undefined : Number(e.target.value) })} />
            </label>
            <Button type="submit" disabled={!ready}>
              {at < 0 ? "Add" : "Change"}
            </Button>
          </form>
        )}
        {lines.length > 15 && <input aria-label="Search records" type="search" className="field max-w-sm" placeholder="Search records" value={search} onChange={(e) => setSearch(e.target.value)} />}
        <div className="overflow-hidden rounded-lg border border-line">
          <Table filtered head={["Name", "Type", "Data", "TTL", ""]} empty={search ? "Nothing matches." : "No records yet."}>
            {all.slice(0, most).map(({ i, r }) => (
              <tr key={i} className={i === at ? "bg-hover" : ""}>
                <Cell className="font-mono text-sm break-all">{r.name}</Cell>
                <Cell>{r.type}</Cell>
                <Cell className="font-mono text-sm break-all">{r.data}</Cell>
                <Cell className="tabular-nums">{r.ttl}</Cell>
                <Cell className="w-0 py-1">
                  {operate && (
                    <div className="flex justify-end">
                      <IconButton
                        label={`Edit ${r.name} ${r.type}`}
                        onClick={() => {
                          setNow(r);
                          setAt(i);
                        }}
                      >
                        <Pencil size={16} />
                      </IconButton>
                      <IconButton
                        label={`Delete ${r.name} ${r.type}`}
                        onClick={() => {
                          setLines(lines.filter((_, j) => j !== i));
                          setAt(-1);
                        }}
                      >
                        <Trash2 size={16} />
                      </IconButton>
                    </div>
                  )}
                </Cell>
              </tr>
            ))}
          </Table>
        </div>
        {all.length > most && <p className="text-sm text-soft">The first {most} of {all.length.toLocaleString()}. Search to find others.</p>}
        <div className="flex justify-end gap-2 border-t border-line pt-4">
          <Button onClick={onClose}>{operate ? "Cancel" : "Close"}</Button>
          {operate && (
            <Button
              look="main"
              disabled={edit.isPending || JSON.stringify(lines) === JSON.stringify(of.records ?? [])}
              onClick={() =>
                edit.mutate(
                  (c) => {
                    const h = hostedOf(c).find((x) => x.name === of.name);
                    if (!h) throw new Error(`${nameIn(of)} does not exist any more`);
                    if (JSON.stringify(h.records ?? []) !== JSON.stringify(of.records ?? [])) throw new Error("Somebody else changed these records meanwhile. Close this and open it again to see them.");
                    h.records = lines;
                  },
                  { onSuccess: onClose },
                )
              }
            >
              Save to draft
            </Button>
          )}
        </div>
      </div>
    </Dialog>
  );
}

// ---- zones ----

const states: Record<string, string> = { published: "published", active: "active", retired: "retired" };

/** What the domain above has to know about a signed zone. */
function Signatures({ name, onClose }: { name: string; onClose: () => void }) {
  const zones = useZones();
  const z = zones.data?.zones.find((x) => x.kind !== "block-list" && !x.view && same(x.name, name));
  const { operate } = useRights();
  const run = useAction((action: "renew-key" | "renew-main-key" | "main-key-known") => take(client.POST("/status/dns-filter/zones/{name}/{action}", { params: { path: { name, action } } })).then(() => zones.refetch()));
  const waiting = z?.keys?.some((k) => k.waiting);
  return (
    <Dialog wide title={`DNSSEC keys of ${name}`} onClose={onClose}>
      <div className="space-y-4 text-sm">
        {run.error && <Notice tone="bad">{run.error.message}</Notice>}
        {!z?.signed ? (
          <p className="text-soft">The zone is not signed yet. Commit first, and wait a moment.</p>
        ) : (
          <>
            <div>
              <h3 className="mb-1 font-medium">DS records for the registrar</h3>
              <p className="mb-3 text-soft">Publish this DS record in the parent zone, at the registrar of the domain. Validation works only then.</p>
              <ul className="space-y-2">
                {(z.ds ?? []).map((d) => (
                  <li key={d} className="flex items-start gap-2 rounded-md border border-line bg-raised p-3 font-mono text-xs break-all">
                    <span className="min-w-0 flex-1">{d}</span> <CopyButton text={d} />
                  </li>
                ))}
              </ul>
            </div>
            <div className="overflow-hidden rounded-lg border border-line">
              <Table head={["Key", "Role", "State"]} empty="No keys.">
                {(z.keys ?? []).map((k) => (
                  <tr key={k.tag}>
                    <Cell className="font-mono">{k.tag}</Cell>
                    <Cell>{k.main ? "KSK" : "ZSK"}</Cell>
                    <Cell>
                      {states[k.state] ?? k.state} {k.waiting && <Tag tone="warn">waiting for the DS at the parent</Tag>}
                    </Cell>
                  </tr>
                ))}
              </Table>
            </div>
            {waiting && <Notice tone="warn">Once the domain above shows the new DS record, say so here. The old key then goes.</Notice>}
          </>
        )}
        <div className="flex flex-wrap justify-end gap-2 border-t border-line pt-4">
          {operate && z?.signed && (
            <>
              <Button disabled={run.isPending} onClick={() => run.mutate("renew-key")}>
                Roll ZSK
              </Button>
              {waiting ? (
                <Button disabled={run.isPending} onClick={() => run.mutate("main-key-known")}>
                  DS is published at the parent
                </Button>
              ) : (
                <Button disabled={run.isPending} onClick={() => run.mutate("renew-main-key")}>
                  Roll KSK
                </Button>
              )}
            </>
          )}
          <Button onClick={onClose}>Close</Button>
        </div>
      </div>
    </Dialog>
  );
}

const keyNames = (c: Config) => named(c, "key").map((h) => ({ value: nameIn(h) }));
const others: Field[] = [
  { key: "address", label: "Address and port", help: texts.address, placeholder: "192.0.2.53:53" },
  { key: "tsig_key", label: "Key", help: texts.tsigKey, type: "choice", none: "None", options: keyNames },
];
const is = (key: string, value: string) => (i: Item) => i[key] === value;
const verify = { type: "choice" as const, none: "Ignore (skip validation)", options: () => [{ value: "if_present", label: "Verify if present" }, { value: "required", label: "Require" }] };

const transfers: Field[] = [
  { key: "transfer_allow_cidrs", label: "Allow zone transfer (AXFR/IXFR)", help: texts.transferAllowCidrs, net: { take: "network" }, type: "list", placeholder: "192.0.2.53/32", more: true },
  { key: "transfer_tsig_key", label: "TSIG key", help: texts.transferTsigKey, type: "choice", none: "None", options: keyNames, more: true },
];
const zoneFields = (_: Config, adding: boolean): Field[] => [
  { key: "name", label: "Domain", placeholder: "house.example", help: texts.name },
  {
    key: "kind",
    label: "Zone type", help: texts.kind,
    type: "choice",
    options: () => [
      { value: "primary", label: "Primary" },
      { value: "secondary", label: "Secondary" },
    ],
  },
  ...(adding
    ? [
        { key: "server", label: "Primary name server (MNAME)", placeholder: "ns", help: texts.server, show: is("kind", "primary") },
        { key: "serverAddress", label: "Address (glue)", placeholder: "192.168.1.1", help: texts.serverAddress, show: is("kind", "primary") },
      ]
    : []),
  { key: "primaries", label: "Primary servers", help: texts.primaries, type: "items", fields: others, fresh: { address: "" }, show: is("kind", "secondary") },
  { key: "signed", label: "DNSSEC signing", type: "check", help: texts.signed, show: is("kind", "primary") },
  { key: "allow_query_cidrs", label: "Query ACL", help: texts.allowQueryCidrs, net: { take: "network" }, type: "list", placeholder: "Everybody who may ask" },
  { key: "soa.rname", label: "Responsible mailbox (RNAME)", help: texts.soaRname, placeholder: "hostmaster@house.example", more: true, show: is("kind", "primary") },
  ...(adding ? [] : [{ key: "soa.mname", label: "Primary name server (MNAME)", help: texts.soaMname, more: true, show: is("kind", "primary") }]),
  { key: "default_ttl", label: "Default TTL (seconds)", help: texts.defaultTtl, type: "number", placeholder: "3600", more: true, show: is("kind", "primary") },
  { key: "dnssec.algorithm", label: "DNSSEC algorithm", help: texts.dnssecAlgorithm, type: "choice", number: true, none: "ECDSAP256SHA256", options: () => [{ value: "8", label: "RSASHA256" }], more: true, show: (i) => Boolean(i.signed) },
  { key: "dnssec.nsec_mode", label: "Denial of existence", help: texts.dnssecNsecMode, type: "choice", none: "NSEC3", options: () => [{ value: "nsec", label: "NSEC" }], more: true, show: (i) => Boolean(i.signed) },
  { key: "dnssec.zsk_lifetime_days", label: "ZSK lifetime (days)", help: texts.dnssecZskLifetimeDays, type: "number", placeholder: "90", more: true, show: (i) => Boolean(i.signed) },
  ...transfers,
  { key: "notify", label: "NOTIFY targets", help: texts.notify, type: "items", fields: others, fresh: { address: "" }, more: true },
  { key: "catalog_zone", label: "Catalog zone", help: texts.catalogZone, type: "choice", none: "None", options: (c) => named(c, "catalog").filter((h) => settingsOf(h).role === "producer").map((h) => ({ value: nameIn(h) })), more: true },
  { key: "update_allow_cidrs", label: "Allow dynamic updates (RFC 2136)", net: { take: "network" }, type: "list", placeholder: "192.168.1.20/32", help: texts.updateAllowCidrs, more: true, show: is("kind", "primary") },
  { key: "update_tsig_keys", label: "TSIG keys", help: texts.updateTsigKeys, type: "list", only: true, any: "None", options: keyNames, more: true, show: is("kind", "primary") },
  { key: "zonemd_generate", label: "ZONEMD", help: texts.zonemdGenerate, type: "check", more: true, show: is("kind", "primary") },
  { key: "zonemd_verify", label: "ZONEMD verification", help: texts.zonemdVerify, ...verify, more: true, show: is("kind", "secondary") },
];

const mailOf = (r: unknown) => {
  let found = false;
  // The first dot without a backslash stands for the @.
  return bare(r).replace(/\\(.)|\./g, (_, kept?: string) => kept ?? (found ? "." : ((found = true), "@")));
};
const rnameOf = (m: string) => {
  const at = m.lastIndexOf("@");
  return at < 0 ? `${bare(m)}.` : `${m.slice(0, at).replace(/[\\.]/g, "\\$&")}.${bare(m.slice(at + 1))}.`;
};

function zoneForm(_: Hosted, s: Settings): Item {
  const soa = s.soa as Settings | undefined;
  return { kind: "primary", ...s, signed: Boolean(s.dnssec), soa: soa && { ...soa, mname: bare(soa.mname), rname: mailOf(soa.rname) }, transfer_tsig_key: bare(s.transfer_tsig_key) || undefined, catalog_zone: bare(s.catalog_zone) || undefined };
}
function zoneSettings(item: Item, old?: Hosted) {
  const { signed, server, serverAddress, soa: typed, dnssec, ...rest } = item as Item & { server?: string; serverAddress?: string };
  const name = bare(item.name);
  const before = old ? settingsOf(old) : {};
  const primary = item.kind === "primary";
  const soa = (typed ?? {}) as { mname?: string; rname?: string };
  const mname = old ? `${bare(soa.mname) || `ns.${name}`}.` : wholeName(server || "ns", name);
  const settings: Settings = {
    // A hidden input is missing here, and then its setting has to go.
    ...Object.fromEntries(zoneFields({} as Config, false).map((f) => [f.key.split(".")[0], undefined]).filter(([k]) => k !== "name" && k !== "signed")),
    ...rest,
    soa: primary ? { ...(before.soa as Settings | undefined), mname, rname: rnameOf(soa.rname || `hostmaster@${name}`) } : undefined,
    dnssec: primary && signed ? { ...(before.dnssec as Settings | undefined), algorithm: 13, nsec_mode: "nsec3", ...(dnssec as Settings | undefined) } : undefined,
  };
  if (primary && !old) {
    const inside = mname.toLowerCase().endsWith(`.${name.toLowerCase()}.`);
    const ttl = Number(item.default_ttl) || 3600;
    const at = (serverAddress ?? "").trim();
    return { settings, records: [`${name}. ${ttl} NS ${mname}`, ...(inside && at ? [`${mname} ${ttl} ${at.includes(":") ? "AAAA" : "A"} ${at}`] : [])] };
  }
  return primary ? { settings } : { settings, records: undefined };
}

const stateOf = (zones: State[] | undefined, kind: "zone" | "block-list" | "catalog", name: string, view?: string) =>
  zones?.find((z) => (kind === "zone" ? z.kind === "primary" || z.kind === "secondary" : z.kind === kind) && same(z.name, name) && (z.view ?? "") === (view ?? ""));

function Condition({ s }: { s?: State }) {
  if (!s) return <span className="text-soft">—</span>;
  return (
    <div className="space-y-1 text-xs">
      {s.error ? <p className="max-w-xs break-words text-bad">{s.error}</p> : s.expired ? <Tag tone="bad">expired</Tag> : s.waiting ? <Tag tone="warn">loading</Tag> : <Tag tone="good">serving</Tag>}
      {s.updated && <p className="text-soft">Last transfer {when(s.updated)}</p>}
    </div>
  );
}

function Fetch({ name, zone }: { name: string; zone?: State }) {
  const zones = useZones();
  const { operate } = useRights();
  const run = useAction(() => take(client.POST("/status/dns-filter/zones/{name}/{action}", { params: { path: { name, action: "refresh" } } })).then(() => zones.refetch()));
  if (!operate || !zone) return null;
  return (
    <IconButton label={run.error ? run.error.message : `Transfer ${name} now`} disabled={run.isPending} onClick={() => run.mutate(undefined)}>
      <RefreshCw size={16} className={run.isPending ? "animate-spin" : run.error ? "text-bad" : ""} />
    </IconButton>
  );
}

const algorithms = ["hmac-sha256", "hmac-sha384", "hmac-sha512"];
const algorithm: Omit<Field, "key"> = { label: "Type", type: "choice", options: () => algorithms.map((value) => ({ value, label: value.replace("hmac-sha", "SHA-") })) };
const secret = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));

/** Domains that this firewall answers for itself. */
export function DnsZones() {
  const draft = useDraft();
  const zones = useZones().data?.zones;
  const [records, setRecords] = useState<Hosted | null>(null);
  const [signatures, setSignatures] = useState("");
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const names = named(config, "zone").map((h) => ({ value: nameIn(h) }));
  const odoh = hostedOf(config).find((h) => h.name === "odoh");
  return (
    <>
      <PageHead title="DNS zones" about={texts.dnsZones}>
        <FilterState />
      </PageHead>
      <div className="mb-4 space-y-2 empty:hidden">
        <FilterNotice off="Zones only answer while the DNS filter runs." />
      </div>
      <div className="space-y-4">
        <Hosts
          kind="zone"
          title="Zones"
          noun="DNS zone"
          empty="No DNS zones."
          fields={zoneFields}
          fresh={{ kind: "primary" }}
          toForm={zoneForm}
          fromForm={zoneSettings}
          columns={[
            { head: "Domain", cell: (h) => <span className="font-medium">{nameIn(h)}</span> },
            { head: "Records", cell: (h, s) => (s.kind === "secondary" ? <>from <Words of={((s.primaries ?? []) as Item[]).map((p) => String(p.address))} any="nobody" /></> : `${h.records?.length ?? "changed by other programs"}`) },
            {
              head: "Signed",
              cell: (h, s) => (s.dnssec ? <Button look="quiet" onClick={() => setSignatures(nameIn(h))}><KeyRound size={15} /> DS record</Button> : <span className="text-soft">no</span>),
            },
            { head: "State", cell: (h) => <Condition s={stateOf(zones, "zone", nameIn(h))} /> },
          ]}
          actions={(h) => {
            const s = settingsOf(h);
            return s.kind === "secondary" ? (
              <Fetch name={nameIn(h)} zone={stateOf(zones, "zone", nameIn(h))} />
            ) : (
              h.records && (
                <Button look="quiet" className="whitespace-nowrap" aria-label={`Records of ${nameIn(h)}`} onClick={() => setRecords(h)}>
                  <ListIcon size={15} /> Records
                </Button>
              )
            );
          }}
        />
        {(names.length > 0 || named(config, "view").length > 0) && (
          <Hosts
            kind="view"
            of="dnsFilter.views"
            title="Views (split-horizon DNS)"
            about={texts.viewsSplitHorizonDns}
            noun="view"
            fresh={{ zone: names.length === 1 ? names[0]!.value : "", active: true }}
            fields={(_, adding) => [
              ...(adding ? [{ key: "zone", label: "Zone", help: texts.zone, type: "choice" as const, options: () => names }] : []),
              { key: "view", label: "Name", placeholder: "inside", help: texts.view },
              { key: "cidrs", label: "Match clients", help: texts.cidrs, net: { take: "network" }, type: "list", placeholder: "192.168.0.0/16" },
              { key: "active", label: "Enabled", help: texts.active, type: "check" },
              { key: "bound_tsig_keys", label: "Match TSIG keys", help: texts.boundTsigKeys, type: "list", only: true, any: "None", options: keyNames, more: true },
            ]}
            toForm={(h) => ({ view: h.name.split("/")[2], zone: h.name.split("/")[1] })}
            fromForm={(item, old) => {
              const { zone, view, name: _, ...rest } = item;
              if (!zone || !String(view ?? "").trim()) throw new Error("Choose the zone, and enter a name");
              const from = hostedOf(config).find((h) => h.name === `zone/${String(zone)}`);
              return {
                name: `${String(zone)}/${String(view).trim()}`,
                settings: { cidrs: undefined, active: undefined, bound_tsig_keys: undefined, ...(old ? {} : { kind: "primary", soa: from && settingsOf(from).soa }), ...rest },
                // It starts with the answers that everybody gets.
                ...(old ? {} : { records: from?.records ?? [] }),
              };
            }}
            columns={[
              { head: "View", cell: (h) => <span className="font-medium">{h.name.split("/")[2]}</span> },
              { head: "Zone", cell: (h) => h.name.split("/")[1] },
              { head: "Role", cell: (_, s) => <Words of={s.cidrs} any="nobody" /> },
              { head: "Records", cell: (h) => h.records?.length ?? "—" },
              { head: "State", cell: (h, s) => (s.active ? <Condition s={stateOf(zones, "zone", h.name.split("/")[1]!, h.name.split("/")[2])} /> : <Tag>off</Tag>) },
            ]}
            actions={(h) => (
              <Button look="quiet" className="whitespace-nowrap" aria-label={`Records of ${nameIn(h)}`} onClick={() => setRecords(h)}>
                <ListIcon size={15} /> Records
              </Button>
            )}
          />
        )}
        <Hosts
          kind="rpz"
          of="dnsFilter.rpz"
          title="Response policy zones (RPZ)"
          about={texts.responsePolicyZonesRpz}
          noun="response policy zone"
          fresh={{ source_type: "transfer", policy_override: "given", min_refresh_seconds: 60, tsig_algorithm: "hmac-sha256" }}
          toForm={(h) => ({ file: h.file, secret: h.secret })}
          fromForm={({ file, secret: key, name: _, ...rest }) => ({
            settings: { primary: undefined, tsig_key_name: undefined, tsig_algorithm: undefined, zonemd_verify: undefined, ...rest, ...(rest.tsig_key_name ? {} : { tsig_algorithm: undefined }) },
            file: rest.source_type === "file" ? String(file ?? "") : undefined,
            secret: key && rest.tsig_key_name ? String(key) : undefined,
          })}
          fields={[
            { key: "name", label: "Zone name", help: texts.name2, placeholder: "rpz.provider.example" },
            { key: "source_type", label: "Source", help: texts.sourceType, type: "choice", options: () => [{ value: "transfer", label: "Zone transfer" }, { value: "file", label: "Zone file" }] },
            { key: "primary", label: "Primary server", help: texts.primary, placeholder: "192.0.2.53:53", show: is("source_type", "transfer") },
            { key: "tsig_key_name", label: "TSIG key name", help: texts.tsigKeyName, show: is("source_type", "transfer") },
            { key: "secret", label: "TSIG secret", help: texts.secret, show: (i) => i.source_type === "transfer" && given(i.tsig_key_name) },
            { key: "tsig_algorithm", ...algorithm, label: "TSIG algorithm", help: texts.tsigAlgorithm, show: (i) => i.source_type === "transfer" && given(i.tsig_key_name) },
            {
              key: "policy_override",
              label: "Policy action", help: texts.policyOverride,
              type: "choice",
              options: () => [
                { value: "given", label: "As given by the zone (GIVEN)" },
                { value: "nxdomain", label: "NXDOMAIN" },
                { value: "nodata", label: "NODATA" },
                { value: "drop", label: "DROP" },
                { value: "tcp_only", label: "TCP-ONLY" },
                { value: "passthru", label: "PASSTHRU" },
                { value: "disabled", label: "DISABLED (log only)" },
              ],
            },
            { key: "file", label: "Zone file", help: texts.file, type: "file", show: is("source_type", "file"), placeholder: "bad.example CNAME ." },
            { key: "min_refresh_seconds", label: "Minimum refresh (seconds)", help: texts.minRefreshSeconds, type: "number", more: true, show: is("source_type", "transfer") },
            { key: "zonemd_verify", label: "ZONEMD verification", help: texts.zonemdVerify2, ...verify, more: true, show: is("source_type", "transfer") },
          ]}
          columns={[
            { head: "Name", cell: (h) => <span className="font-medium">{nameIn(h)}</span> },
            { head: "From", cell: (_, s) => (s.source_type === "file" ? "a file" : <span className="font-mono">{String(s.primary ?? "")}</span>) },
            { head: "Entries", cell: (h) => stateOf(zones, "block-list", nameIn(h))?.records?.toLocaleString() ?? "—" },
            { head: "Hits", cell: (h) => stateOf(zones, "block-list", nameIn(h))?.hits?.toLocaleString() ?? "—" },
            { head: "State", cell: (h) => <Condition s={stateOf(zones, "block-list", nameIn(h))} /> },
          ]}
          actions={(h) => settingsOf(h).source_type === "transfer" && <Fetch name={nameIn(h)} zone={stateOf(zones, "block-list", nameIn(h))} />}
        />
        <Hosts
          kind="key"
          of="dnsFilter.keys"
          title="TSIG keys"
          about={texts.tsigKeys}
          noun="TSIG key"
          fresh={() => ({ algorithm: "hmac-sha256", secret: secret() })}
          toForm={(h) => ({ secret: h.secret })}
          fromForm={({ secret: key, name: _, ...rest }) => ({ settings: rest, ...(key ? { secret: String(key) } : {}) })}
          fields={[
            { key: "name", label: "Name", placeholder: "transfer", help: texts.name3 },
            { key: "algorithm", ...algorithm },
            { key: "secret", label: "Secret", help: texts.secret2 },
          ]}
          columns={[
            { head: "Name", cell: (h) => <span className="font-medium">{nameIn(h)}</span> },
            { head: "Type", cell: (_, s) => String(s.algorithm ?? "").replace("hmac-sha", "SHA-") },
          ]}
        />
        <Hosts
          kind="catalog"
          of="dnsFilter.catalogs"
          title="Catalog zones"
          about={texts.catalogZones}
          noun="catalog zone"
          fresh={{ role: "producer" }}
          fromForm={({ name: _, ...rest }) => ({ settings: { primaries: undefined, transfer_allow_cidrs: undefined, transfer_tsig_key: undefined, notify: undefined, ...rest } })}
          fields={[
            { key: "name", label: "Name", help: texts.name4, placeholder: "catalog.house.example" },
            { key: "role", label: "Role", help: texts.role, type: "choice", options: () => [{ value: "producer", label: "Producer" }, { value: "consumer", label: "Consumer" }] },
            { key: "primaries", label: "Primary servers", help: texts.primaries2, type: "items", fields: others, fresh: { address: "" }, show: is("role", "consumer") },
            ...transfers.map((f) => ({ ...f, more: false, show: is("role", "producer") })),
            { key: "notify", label: "NOTIFY targets", help: texts.notify2, type: "items", fields: others, fresh: { address: "" }, show: is("role", "producer") },
          ]}
          columns={[
            { head: "Name", cell: (h) => <span className="font-medium">{nameIn(h)}</span> },
            { head: "Producer", cell: (_, s) => (s.role === "consumer" ? "another server" : "this firewall") },
            { head: "Member zones", cell: (h) => <Words of={stateOf(zones, "catalog", nameIn(h))?.members} any="—" /> },
            { head: "State", cell: (h) => <Condition s={stateOf(zones, "catalog", nameIn(h))} /> },
          ]}
        />
        <Hosts
          kind="trust-anchor"
          title="Trust anchors"
          about={texts.trustAnchors}
          noun="trust anchor"
          fields={[
            { key: "zone", label: "Domain", help: texts.zone2, placeholder: "corp.example" },
            { key: "ds", label: "DS record", placeholder: "12345 13 2 49FD46E6C4B45C55D4AC…", help: texts.ds },
          ]}
          toForm={(h) => ({ zone: h.name.split("/")[1] })}
          fromForm={({ zone, ds }) => {
            const words = String(ds ?? "").trim().split(/\s+/);
            if (!zone || words.length < 4) throw new Error("Enter the domain and its whole DS record");
            return { name: `${zone === "." ? "." : bare(zone)}/${words[0]}-${words.slice(3).join("").toLowerCase().slice(0, 8)}`, settings: { ds: words.join(" ") } };
          }}
          columns={[
            { head: "Domain", cell: (h) => <span className="font-medium">{h.name.split("/")[1]}</span> },
            { head: "DS record", cell: (_, s) => <span className="font-mono text-xs break-all">{String(s.ds ?? "")}</span> },
          ]}
        />
        <Hosts
          kind="no-validation"
          title="Negative trust anchors"
          about={texts.negativeTrustAnchors}
          noun="negative trust anchor"
          fresh={() => ({ expires_at: `${new Date(Date.now() + 7 * 86400_000).toISOString().slice(0, 19)}Z` })}
          fields={[
            { key: "name", label: "Domain", help: texts.name5, placeholder: "broken.example" },
            { key: "expires_at", label: "Expires", help: texts.expiresAt, type: "time" },
            { key: "reason", label: "Reason" },
          ]}
          fromForm={({ name: _, ...rest }) => ({ settings: { reason: undefined, ...rest } })}
          columns={[
            { head: "Domain", cell: (h) => <span className="font-medium">{nameIn(h)}</span> },
            { head: "Expires", cell: (_, s) => (s.expires_at ? when(String(s.expires_at)) : "—") },
            { head: "Reason", cell: (_, s) => String(s.reason ?? "") },
          ]}
        />
        <Odoh config={config} now={odoh} />
      </div>
      {records && <Records of={records} onClose={() => setRecords(null)} />}
      {signatures && <Signatures name={signatures} onClose={() => setSignatures("")} />}
    </>
  );
}

const odohFields: Field[] = [
  { key: "target_enabled", label: "Act as ODoH target", type: "check", help: texts.targetEnabled },
  { key: "proxy_enabled", label: "Act as ODoH proxy", help: texts.proxyEnabled, type: "check" },
  { key: "proxy_targets", label: "ODoH targets", help: texts.proxyTargets, type: "items", fields: [{ key: "host", label: "Name", help: texts.host, placeholder: "odoh.example.com" }, { key: "ca_pem", label: "CA certificate (PEM)", help: texts.caPem }], fresh: { host: "", ca_pem: "" }, show: (i) => Boolean(i.proxy_enabled) },
  { key: "proxy_timeout_ms", label: "Timeout (ms)", help: texts.proxyTimeoutMs, type: "number", placeholder: "2000", show: (i) => Boolean(i.proxy_enabled) },
  { key: "key_rotation_hours", label: "Key rotation (hours)", help: texts.keyRotationHours, type: "number", placeholder: "24", show: (i) => Boolean(i.target_enabled) },
];

/** There is only one of these, so it has no list. */
function Odoh({ config, now }: { config: Config; now?: Hosted }) {
  const edit = useEdit();
  const { operate } = useRights();
  const [open, setOpen] = useState(false);
  const s = now ? settingsOf(now) : {};
  const words = [...(s.target_enabled ? ["target"] : []), ...(s.proxy_enabled ? ["proxy"] : [])];
  return (
    <Panel>
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
        <div className="min-w-0 flex-1 basis-72">
          <h2 className="flex items-center gap-2 font-semibold">
            Oblivious DNS over HTTPS (ODoH) <Help title="Oblivious DNS over HTTPS (ODoH)" about={{ doc: "dns-filtering#zones-of-your-own", text: "ODoH (RFC 9230) separates who asks from what is asked: a proxy sees the address of the client but not the query, and a target sees the query but not the client. This firewall can be either. Few clients support it." }} /> {words.length ? <Tag tone="good">{words.join(", ")}</Tag> : <Tag>off</Tag>}
          </h2>
        </div>
        <Button disabled={!operate} onClick={() => setOpen(true)}>
          <Pencil size={15} /> Change
        </Button>
      </div>
      {open && (
        <Editor
          title="Oblivious DNS over HTTPS (ODoH)"
          fields={odohFields}
          initial={s}
          config={config}
          onClose={() => setOpen(false)}
          onSave={(item) =>
            edit.mutateAsync((c) => {
              const d = (c.dnsFilter ??= {} as NonNullable<Config["dnsFilter"]>);
              const rest = hostedOf(c).filter((h) => h.name !== "odoh");
              const kept = Object.fromEntries(Object.entries(item).filter(([, v]) => given(v)));
              const l = Object.keys(kept).length ? [...rest, { name: "odoh", settings: JSON.stringify(kept) }] : rest;
              d.hosted = l.length ? l : undefined;
            })
          }
        />
      )}
    </Panel>
  );
}
