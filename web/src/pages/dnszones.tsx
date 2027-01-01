import { useQuery } from "@tanstack/react-query";
import { KeyRound, List as ListIcon, Pencil, Plus, RefreshCw, Trash2 } from "lucide-react";
import { type ReactNode, useState } from "react";
import { client, type Config, samePath, take, useAction, useDraft, useEdit, useRights } from "../api";
import { Words } from "../collection";
import { Editor, type Field, type Item } from "../form";
import type { components } from "../schema";
import { Button, Cell, CopyButton, Dialog, IconButton, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { FilterNotice, FilterState, useFilter } from "./dnsfilter";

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
const bare = (s: unknown) => String(s ?? "").trim().replace(/\.$/, "");
const same = (a: unknown, b: unknown) => bare(a).toLowerCase() === bare(b).toLowerCase();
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
function Hosts({ kind, title, about, noun, empty, columns, fields, fresh = {}, toForm, fromForm, actions }: {
  kind: string;
  title: string;
  about: string;
  noun: string;
  /** Without it, a kind that few people need is only its heading until there is one. */
  empty?: string;
  columns: Column[];
  fields: Field[] | ((config: Config, adding: boolean) => Field[]);
  fresh?: Item | (() => Item);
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
    const old = open?.old;
    const made = fromForm?.(item, old) ?? { settings: item };
    const { name: _, ...rest } = { ...(made.settings ?? {}) };
    // What the form does not have stays.
    const settings = Object.fromEntries(Object.entries({ ...(old ? settingsOf(old) : {}), ...rest }).filter(([, v]) => given(v)));
    const name = made.name ?? bare(item.name);
    const h: Hosted = { ...old, name: `${kind}/${name}`, settings: Object.keys(settings).length ? JSON.stringify(settings) : undefined };
    for (const k of ["records", "file", "secret"] as const) if (k in made) Object.assign(h, { [k]: made[k] });
    await change((l) => {
      if (!old) return [...l, h];
      const before = nameIn(old);
      return l.map((x) => (x.name === old.name ? h : name === before ? x : renamed(x, kind, before, name)));
    });
  };
  return (
    <Panel>
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 not-last:border-b not-last:border-line">
        <div className="min-w-0 flex-1 basis-72">
          <h2 className="font-semibold">{title}</h2>
          <p className="max-w-3xl text-sm text-soft">{about}</p>
        </div>
        {operate && (
          <Button onClick={() => setOpen({ item: { name: "", ...(typeof fresh === "function" ? fresh() : fresh) } })}>
            <Plus size={16} /> Add {noun}
          </Button>
        )}
      </div>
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
          keyField={list[0]?.key === "name" ? "name" : undefined}
          taken={items.filter((h) => h !== open.old && h.name !== open.old?.name).map(nameIn)}
          onClose={() => setOpen(null)}
          onSave={save}
        />
      )}
    </Panel>
  );
}

// ---- records ----

type Entry = { name: string; ttl?: number; type: string; data: string };
const recordTypes = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "PTR", "CAA", "DNAME", "SVCB", "HTTPS", "TLSA", "SSHFP", "NAPTR", "DS"];
const pointing = ["CNAME", "NS", "MX", "SRV", "PTR", "DNAME"]; // their last word is a name
const examples: Record<string, string> = { A: "192.0.2.10", AAAA: "2001:db8::10", CNAME: "www", MX: "10 mail", TXT: "v=spf1 -all", NS: "ns", SRV: "10 5 5060 sip", PTR: "nas.example.com", CAA: '0 issue "letsencrypt.org"' };

/** A name as it stands in a zone: without the zone, and @ for the zone itself. */
function inZone(name: string, zone: string) {
  const n = bare(name);
  const z = bare(zone).toLowerCase();
  if (n.toLowerCase() === z) return "@";
  return n.toLowerCase().endsWith(`.${z}`) ? n.slice(0, -z.length - 1) : `${n}.`;
}
/** The whole name. Inside a zone, a name with a dot at its end is whole already. */
function wholeName(name: string, zone: string) {
  const n = name.trim();
  if (n === "@" || !n) return `${bare(zone)}.`;
  if (n.endsWith(".")) return n;
  return same(n, zone) || n.toLowerCase().endsWith(`.${bare(zone).toLowerCase()}`) ? `${n}.` : `${n}.${bare(zone)}.`;
}
function readRecord(line: string, zone: string): Entry {
  const m = /^(\S+)\s+(\d+)\s+(?:IN\s+)?(\S+)\s+([\s\S]*)$/.exec(line.trim());
  if (!m) return { name: line, type: "", data: "" };
  const [, name = "", ttl, type = "", data = ""] = m;
  const words = data.split(/\s+/);
  const one = type === "TXT" && /^"((?:[^"\\]|\\.)*)"$/.exec(data);
  return {
    name: inZone(name, zone),
    ttl: Number(ttl),
    type,
    data: pointing.includes(type) && words.at(-1) !== "." ? [...words.slice(0, -1), inZone(words.at(-1)!, zone)].join(" ") : one ? one[1]!.replace(/\\(["\\])/g, "$1") : data,
  };
}
function writeRecord(r: Entry, zone: string, ttl: number) {
  const data = r.data.trim();
  const words = data.split(/\s+/);
  const last = words.at(-1)!;
  // A target such as mail.other.example is another domain, and one such as mail is in this zone.
  const target = last === "." || last.endsWith(".") ? last : last.includes(".") ? `${last}.` : wholeName(last, zone);
  const out = pointing.includes(r.type) ? [...words.slice(0, -1), target].join(" ") : r.type === "TXT" && !data.startsWith('"') ? (data.match(/[\s\S]{1,250}/g) ?? [""]).map((t) => `"${t.replace(/(["\\])/g, "\\$1")}"`).join(" ") : data;
  return `${wholeName(r.name, zone)} ${r.ttl ?? ttl} ${r.type} ${out}`;
}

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
    <Dialog wide title={`Records of ${nameIn(of)}`} onClose={onClose}>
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
              <input className="field py-2!" value={now.name} placeholder="@ for the zone itself" autoComplete="off" onChange={(e) => setNow({ ...now, name: e.target.value })} />
            </label>
            <label className="min-w-0 text-sm">
              <span className="mb-1.5 block text-ink-2">Type</span>
              <select className="field py-2!" value={now.type} onChange={(e) => setNow({ ...now, type: e.target.value })}>
                {[...new Set([...recordTypes, now.type])].map((t) => (
                  <option key={t}>{t}</option>
                ))}
              </select>
            </label>
            <label className="min-w-0 text-sm">
              <span className="mb-1.5 block text-ink-2">Answer</span>
              <input className="field py-2!" value={now.data} placeholder={examples[now.type]} autoComplete="off" onChange={(e) => setNow({ ...now, data: e.target.value })} />
            </label>
            <label className="min-w-0 text-sm">
              <span className="mb-1.5 block text-ink-2">Seconds</span>
              <input className="field py-2!" type="number" min={0} value={now.ttl ?? ""} placeholder={String(usual)} onChange={(e) => setNow({ ...now, ttl: e.target.value === "" ? undefined : Number(e.target.value) })} />
            </label>
            <Button type="submit" disabled={!ready}>
              {at < 0 ? "Add" : "Change"}
            </Button>
          </form>
        )}
        <p className="text-xs text-soft">A name without a dot at its end is in {zone}. Seconds say how long others may remember the answer.</p>
        {lines.length > 15 && <input aria-label="Search the records" type="search" className="field max-w-sm py-1.5!" placeholder="Search the records" value={search} onChange={(e) => setSearch(e.target.value)} />}
        <div className="overflow-hidden rounded-lg border border-line">
          <Table filtered head={["Name", "Type", "Answer", "Seconds", ""]} empty={search ? "Nothing matches." : "No records yet."}>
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
        <div className="flex justify-end gap-2 border-t border-line pt-5">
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

const states: Record<string, string> = { published: "waits for its turn", active: "in use", retired: "on its way out" };

/** What the domain above has to know about a signed zone. */
function Signatures({ name, onClose }: { name: string; onClose: () => void }) {
  const zones = useZones();
  const z = zones.data?.zones.find((x) => x.kind !== "block-list" && !x.view && same(x.name, name));
  const { operate } = useRights();
  const run = useAction((action: "renew-key" | "renew-main-key" | "main-key-known") => take(client.POST("/status/dns-filter/zones/{name}/{action}", { params: { path: { name, action } } })).then(() => zones.refetch()));
  const waiting = z?.keys?.some((k) => k.waiting);
  return (
    <Dialog wide title={`Signatures of ${name}`} onClose={onClose}>
      <div className="space-y-5 text-sm">
        {run.error && <Notice tone="bad">{run.error.message}</Notice>}
        {!z?.signed ? (
          <p className="text-soft">The zone is not signed yet. Commit first, and wait a moment.</p>
        ) : (
          <>
            <div>
              <h3 className="mb-1 font-medium">For your registrar</h3>
              <p className="mb-3 text-soft">Others can only check the signatures when the domain above has this DS record. Enter it where you registered the domain.</p>
              <ul className="space-y-2">
                {(z.ds ?? []).map((d) => (
                  <li key={d} className="flex items-start gap-2 rounded-md border border-line bg-raised p-3 font-mono text-xs break-all">
                    <span className="min-w-0 flex-1">{d}</span> <CopyButton text={d} />
                  </li>
                ))}
              </ul>
            </div>
            <div className="overflow-hidden rounded-lg border border-line">
              <Table head={["Key", "For", "State"]} empty="No keys.">
                {(z.keys ?? []).map((k) => (
                  <tr key={k.tag}>
                    <Cell className="font-mono">{k.tag}</Cell>
                    <Cell>{k.main ? "The zone, known to the domain above" : "The records"}</Cell>
                    <Cell>
                      {states[k.state] ?? k.state} {k.waiting && <Tag tone="warn">waits for the domain above</Tag>}
                    </Cell>
                  </tr>
                ))}
              </Table>
            </div>
            {waiting && <Notice tone="warn">Once the domain above shows the new DS record, say so here. The old key then goes.</Notice>}
          </>
        )}
        <div className="flex flex-wrap justify-end gap-2 border-t border-line pt-5">
          {operate && z?.signed && (
            <>
              <Button disabled={run.isPending} onClick={() => run.mutate("renew-key")}>
                New key for the records
              </Button>
              {waiting ? (
                <Button disabled={run.isPending} onClick={() => run.mutate("main-key-known")}>
                  The domain above has it
                </Button>
              ) : (
                <Button disabled={run.isPending} onClick={() => run.mutate("renew-main-key")}>
                  New main key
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
  { key: "address", label: "Address and port", placeholder: "192.0.2.53:53" },
  { key: "tsig_key", label: "Key", type: "choice", none: "None", options: keyNames },
];
const is = (key: string, value: string) => (i: Item) => i[key] === value;
const verify = { type: "choice" as const, none: "Do not look", options: () => [{ value: "if_present", label: "If it has one" }, { value: "required", label: "It must have one" }] };

const transfers: Field[] = [
  { key: "transfer_allow_cidrs", label: "Servers that may copy it", net: { take: "network" }, type: "list", placeholder: "192.0.2.53/32", more: true },
  { key: "transfer_tsig_key", label: "They need this key", type: "choice", none: "No key", options: keyNames, more: true },
];
const zoneFields = (_: Config, adding: boolean): Field[] => [
  { key: "name", label: "Domain", placeholder: "house.example", help: adding ? undefined : "Its views get the new name too. Names in its records stay" },
  {
    key: "kind",
    label: "Where its records come from",
    type: "choice",
    options: () => [
      { value: "primary", label: "I enter them here" },
      { value: "secondary", label: "From another server" },
    ],
  },
  ...(adding
    ? [
        { key: "server", label: "Name of this DNS server", placeholder: "ns", help: "Every zone needs one. Empty means ns in this domain", show: is("kind", "primary") },
        { key: "serverAddress", label: "Its address", placeholder: "192.168.1.1", help: "The address of this firewall for those who ask", show: is("kind", "primary") },
      ]
    : []),
  { key: "primaries", label: "Servers that have it", type: "items", fields: others, fresh: { address: "" }, show: is("kind", "secondary") },
  { key: "signed", label: "Sign it (DNSSEC)", type: "check", help: "Others can then check that an answer is not forged. Your registrar needs a record for it", show: is("kind", "primary") },
  { key: "allow_query_cidrs", label: "Only answer these networks", net: { take: "network" }, type: "list", placeholder: "Everybody who may ask" },
  { key: "soa.rname", label: "Mail address for questions", placeholder: "hostmaster@house.example", more: true, show: is("kind", "primary") },
  ...(adding ? [] : [{ key: "soa.mname", label: "First DNS server", more: true, show: is("kind", "primary") }]),
  { key: "default_ttl", label: "Seconds for records without their own", type: "number", placeholder: "3600", more: true, show: is("kind", "primary") },
  { key: "dnssec.algorithm", label: "Kind of signature", type: "choice", number: true, none: "ECDSA P-256", options: () => [{ value: "8", label: "RSA" }], more: true, show: (i) => Boolean(i.signed) },
  { key: "dnssec.nsec_mode", label: "Names that do not exist", type: "choice", none: "Hide the others (NSEC3)", options: () => [{ value: "nsec", label: "Show the next one (NSEC)" }], more: true, show: (i) => Boolean(i.signed) },
  { key: "dnssec.zsk_lifetime_days", label: "Days until a new key for the records", type: "number", placeholder: "90", more: true, show: (i) => Boolean(i.signed) },
  ...transfers,
  { key: "notify", label: "Tell these servers about changes", type: "items", fields: others, fresh: { address: "" }, more: true },
  { key: "catalog_zone", label: "List it in the catalog", type: "choice", none: "None", options: (c) => named(c, "catalog").filter((h) => settingsOf(h).role === "producer").map((h) => ({ value: nameIn(h) })), more: true },
  { key: "update_allow_cidrs", label: "Programs at these addresses may change records", net: { take: "network" }, type: "list", placeholder: "192.168.1.20/32", help: "Their changes stay in the filter only", more: true, show: is("kind", "primary") },
  { key: "update_tsig_keys", label: "They need one of these keys", type: "list", only: true, any: "No key", options: keyNames, more: true, show: is("kind", "primary") },
  { key: "zonemd_generate", label: "Add a checksum of the whole zone", type: "check", more: true, show: is("kind", "primary") },
  { key: "zonemd_verify", label: "Checksum of the whole zone", ...verify, more: true, show: is("kind", "secondary") },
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
      {s.error ? <p className="max-w-xs break-words text-bad">{s.error}</p> : s.expired ? <Tag tone="bad">too old, gives no answers</Tag> : s.waiting ? <Tag tone="warn">starting</Tag> : <Tag tone="good">answers</Tag>}
      {s.updated && <p className="text-soft">Copied {when(s.updated)}</p>}
    </div>
  );
}

function Fetch({ name, zone }: { name: string; zone?: State }) {
  const zones = useZones();
  const { operate } = useRights();
  const run = useAction(() => take(client.POST("/status/dns-filter/zones/{name}/{action}", { params: { path: { name, action: "refresh" } } })).then(() => zones.refetch()));
  if (!operate || !zone) return null;
  return (
    <IconButton label={run.error ? run.error.message : `Copy ${name} now`} disabled={run.isPending} onClick={() => run.mutate(undefined)}>
      <RefreshCw size={16} className={run.isPending ? "animate-spin" : run.error ? "text-bad" : ""} />
    </IconButton>
  );
}

const algorithms = ["hmac-sha256", "hmac-sha384", "hmac-sha512"];
const algorithm: Omit<Field, "key"> = { label: "Kind", type: "choice", options: () => algorithms.map((value) => ({ value, label: value.replace("hmac-sha", "SHA-") })) };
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
      <PageHead title="DNS zones" about="Whole domains that this firewall answers for, for your network or for the internet. For a few names inside, Own names on the page DNS servers are easier.">
        <FilterState />
      </PageHead>
      <div className="mb-4 space-y-2 empty:hidden">
        <FilterNotice off="Zones only answer while the DNS filter runs." />
      </div>
      <div className="space-y-6">
        <Hosts
          kind="zone"
          title="Zones"
          about="Everybody who may ask this firewall gets answers from them, unless a zone says otherwise."
          noun="zone"
          empty="No zones."
          fields={zoneFields}
          fresh={{ kind: "primary" }}
          toForm={zoneForm}
          fromForm={zoneSettings}
          columns={[
            { head: "Domain", cell: (h) => <span className="font-medium">{nameIn(h)}</span> },
            { head: "Records", cell: (h, s) => (s.kind === "secondary" ? <>from <Words of={((s.primaries ?? []) as Item[]).map((p) => String(p.address))} any="nobody" /></> : `${h.records?.length ?? "changed by other programs"}`) },
            {
              head: "Signed",
              cell: (h, s) => (s.dnssec ? <Button look="quiet" className="py-1.5!" onClick={() => setSignatures(nameIn(h))}><KeyRound size={15} /> DS record</Button> : <span className="text-soft">no</span>),
            },
            { head: "State", cell: (h) => <Condition s={stateOf(zones, "zone", nameIn(h))} /> },
          ]}
          actions={(h) => {
            const s = settingsOf(h);
            return s.kind === "secondary" ? (
              <Fetch name={nameIn(h)} zone={stateOf(zones, "zone", nameIn(h))} />
            ) : (
              h.records && (
                <Button look="quiet" className="py-1.5! whitespace-nowrap" aria-label={`Records of ${nameIn(h)}`} onClick={() => setRecords(h)}>
                  <ListIcon size={15} /> Records
                </Button>
              )
            );
          }}
        />
        {(names.length > 0 || named(config, "view").length > 0) && (
          <Hosts
            kind="view"
            title="Other answers for some networks"
            about="A view of a zone with records of its own, such as inside addresses for your own network. It is also called split DNS."
            noun="view"
            fresh={{ zone: names.length === 1 ? names[0]!.value : "", active: true }}
            fields={(_, adding) => [
              ...(adding ? [{ key: "zone", label: "Zone", type: "choice" as const, options: () => names }] : []),
              { key: "view", label: "Name", placeholder: "inside", help: "Small letters, digits and dashes" },
              { key: "cidrs", label: "Networks that get these answers", net: { take: "network" }, type: "list", placeholder: "192.168.0.0/16" },
              { key: "active", label: "In use", type: "check" },
              { key: "bound_tsig_keys", label: "Also for servers with these keys", type: "list", only: true, any: "None", options: keyNames, more: true },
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
              { head: "For", cell: (_, s) => <Words of={s.cidrs} any="nobody" /> },
              { head: "Records", cell: (h) => h.records?.length ?? "—" },
              { head: "State", cell: (h, s) => (s.active ? <Condition s={stateOf(zones, "zone", h.name.split("/")[1]!, h.name.split("/")[2])} /> : <Tag>off</Tag>) },
            ]}
            actions={(h) => (
              <Button look="quiet" className="py-1.5! whitespace-nowrap" aria-label={`Records of ${nameIn(h)}`} onClick={() => setRecords(h)}>
                <ListIcon size={15} /> Records
              </Button>
            )}
          />
        )}
        <Hosts
          kind="rpz"
          title="Block lists that come as a zone"
          about="Response policy zones (RPZ), as security companies offer them. They can also give other answers than a block. They count in their order."
          noun="block list"
          fresh={{ source_type: "transfer", policy_override: "given", min_refresh_seconds: 60, tsig_algorithm: "hmac-sha256" }}
          toForm={(h) => ({ file: h.file, secret: h.secret })}
          fromForm={({ file, secret: key, name: _, ...rest }) => ({
            settings: { primary: undefined, tsig_key_name: undefined, tsig_algorithm: undefined, zonemd_verify: undefined, ...rest, ...(rest.tsig_key_name ? {} : { tsig_algorithm: undefined }) },
            file: rest.source_type === "file" ? String(file ?? "") : undefined,
            secret: key && rest.tsig_key_name ? String(key) : undefined,
          })}
          fields={[
            { key: "name", label: "Name of the zone", placeholder: "rpz.provider.example" },
            { key: "source_type", label: "Where it comes from", type: "choice", options: () => [{ value: "transfer", label: "From a server of its maker" }, { value: "file", label: "A file that I enter" }] },
            { key: "primary", label: "Address and port of that server", placeholder: "192.0.2.53:53", show: is("source_type", "transfer") },
            { key: "tsig_key_name", label: "Name of your key there", show: is("source_type", "transfer") },
            { key: "secret", label: "Secret of the key", help: "It is not shown again after saving", show: (i) => i.source_type === "transfer" && given(i.tsig_key_name) },
            { key: "tsig_algorithm", ...algorithm, label: "Kind of the key", show: (i) => i.source_type === "transfer" && given(i.tsig_key_name) },
            {
              key: "policy_override",
              label: "What it does",
              type: "choice",
              options: () => [
                { value: "given", label: "What the list says" },
                { value: "nxdomain", label: "The name does not exist" },
                { value: "nodata", label: "The name has no address" },
                { value: "drop", label: "No answer at all" },
                { value: "tcp_only", label: "Devices have to ask again over TCP" },
                { value: "passthru", label: "Nothing, and other lists do not count" },
                { value: "disabled", label: "Nothing, only keep track" },
              ],
            },
            { key: "file", label: "Zone file", type: "file", show: is("source_type", "file"), placeholder: "bad.example CNAME ." },
            { key: "min_refresh_seconds", label: "Seconds between two looks, at least", type: "number", more: true, show: is("source_type", "transfer") },
            { key: "zonemd_verify", label: "Checksum of the whole zone", ...verify, more: true, show: is("source_type", "transfer") },
          ]}
          columns={[
            { head: "Name", cell: (h) => <span className="font-medium">{nameIn(h)}</span> },
            { head: "From", cell: (_, s) => (s.source_type === "file" ? "a file" : <span className="font-mono">{String(s.primary ?? "")}</span>) },
            { head: "Names", cell: (h) => stateOf(zones, "block-list", nameIn(h))?.records?.toLocaleString() ?? "—" },
            { head: "Matched", cell: (h) => stateOf(zones, "block-list", nameIn(h))?.hits?.toLocaleString() ?? "—" },
            { head: "State", cell: (h) => <Condition s={stateOf(zones, "block-list", nameIn(h))} /> },
          ]}
          actions={(h) => settingsOf(h).source_type === "transfer" && <Fetch name={nameIn(h)} zone={stateOf(zones, "block-list", nameIn(h))} />}
        />
        <Hosts
          kind="key"
          title="Keys"
          about="Secrets (TSIG) that this and another DNS server share, so that both know who copies or changes a zone."
          noun="key"
          fresh={() => ({ algorithm: "hmac-sha256", secret: secret() })}
          toForm={(h) => ({ secret: h.secret })}
          fromForm={({ secret: key, name: _, ...rest }) => ({ settings: rest, ...(key ? { secret: String(key) } : {}) })}
          fields={[
            { key: "name", label: "Name", placeholder: "transfer", help: "The same at both servers" },
            { key: "algorithm", ...algorithm },
            { key: "secret", label: "Secret", help: "The same at both servers. Copy it now, because it is not shown again after saving" },
          ]}
          columns={[
            { head: "Name", cell: (h) => <span className="font-medium">{nameIn(h)}</span> },
            { head: "Kind", cell: (_, s) => String(s.algorithm ?? "").replace("hmac-sha", "SHA-") },
          ]}
        />
        <Hosts
          kind="catalog"
          title="Catalogs"
          about="A list of zones for other DNS servers, which then add and remove zones by themselves."
          noun="catalog"
          fresh={{ role: "producer" }}
          fromForm={({ name: _, ...rest }) => ({ settings: { primaries: undefined, transfer_allow_cidrs: undefined, transfer_tsig_key: undefined, notify: undefined, ...rest } })}
          fields={[
            { key: "name", label: "Name", placeholder: "catalog.house.example" },
            { key: "role", label: "Who makes it", type: "choice", options: () => [{ value: "producer", label: "This firewall, for other servers" }, { value: "consumer", label: "Another server, and this one follows it" }] },
            { key: "primaries", label: "Servers that have it", type: "items", fields: others, fresh: { address: "" }, show: is("role", "consumer") },
            ...transfers.map((f) => ({ ...f, more: false, show: is("role", "producer") })),
            { key: "notify", label: "Tell these servers about changes", type: "items", fields: others, fresh: { address: "" }, show: is("role", "producer") },
          ]}
          columns={[
            { head: "Name", cell: (h) => <span className="font-medium">{nameIn(h)}</span> },
            { head: "Made by", cell: (_, s) => (s.role === "consumer" ? "another server" : "this firewall") },
            { head: "Zones in it", cell: (h) => <Words of={stateOf(zones, "catalog", nameIn(h))?.members} any="—" /> },
            { head: "State", cell: (h) => <Condition s={stateOf(zones, "catalog", nameIn(h))} /> },
          ]}
        />
        <Hosts
          kind="trust-anchor"
          title="Trusted DNSSEC keys"
          about="Only for domains whose signatures the internet does not know, such as one of your own. Without entries, the keys of the internet count. With entries, add those of the internet too."
          noun="trusted key"
          fields={[
            { key: "zone", label: "Domain", placeholder: "corp.example" },
            { key: "ds", label: "Its DS record", placeholder: "12345 13 2 49FD46E6C4B45C55D4AC…", help: "Number, two kinds and a hash, with spaces between" },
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
          title="Domains without checks for a while"
          about="When the signatures of a domain are broken, its names do not work. Here you can trust it anyway, for 30 days at most."
          noun="domain"
          fresh={() => ({ expires_at: `${new Date(Date.now() + 7 * 86400_000).toISOString().slice(0, 19)}Z` })}
          fields={[
            { key: "name", label: "Domain", placeholder: "broken.example" },
            { key: "expires_at", label: "Until", type: "time" },
            { key: "reason", label: "Why" },
          ]}
          fromForm={({ name: _, ...rest }) => ({ settings: { reason: undefined, ...rest } })}
          columns={[
            { head: "Domain", cell: (h) => <span className="font-medium">{nameIn(h)}</span> },
            { head: "Until", cell: (_, s) => (s.expires_at ? when(String(s.expires_at)) : "—") },
            { head: "Why", cell: (_, s) => String(s.reason ?? "") },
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
  { key: "target_enabled", label: "Answer such questions", type: "check", help: "Another server passes them on, and this firewall does not see who asks" },
  { key: "proxy_enabled", label: "Pass such questions on to others", type: "check" },
  { key: "proxy_targets", label: "Servers to pass them on to", type: "items", fields: [{ key: "host", label: "Name", placeholder: "odoh.example.com" }, { key: "ca_pem", label: "Its certificate authority, in PEM format" }], fresh: { host: "", ca_pem: "" }, show: (i) => Boolean(i.proxy_enabled) },
  { key: "proxy_timeout_ms", label: "Milliseconds to wait for them", type: "number", placeholder: "2000", show: (i) => Boolean(i.proxy_enabled) },
  { key: "key_rotation_hours", label: "Hours until a new key", type: "number", placeholder: "24", show: (i) => Boolean(i.target_enabled) },
];

/** There is only one of these, so it has no list. */
function Odoh({ config, now }: { config: Config; now?: Hosted }) {
  const edit = useEdit();
  const { operate } = useRights();
  const [open, setOpen] = useState(false);
  const s = now ? settingsOf(now) : {};
  const words = [...(s.target_enabled ? ["answers them"] : []), ...(s.proxy_enabled ? ["passes them on"] : [])];
  return (
    <Panel>
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5">
        <div className="min-w-0 flex-1 basis-72">
          <h2 className="flex items-center gap-2 font-semibold">
            Questions without a sender {words.length ? <Tag tone="good">{words.join(", ")}</Tag> : <Tag>off</Tag>}
          </h2>
          <p className="max-w-3xl text-sm text-soft">Oblivious DNS over HTTPS: one server knows who asks, and another one what. Few devices can do it.</p>
        </div>
        <Button disabled={!operate} onClick={() => setOpen(true)}>
          <Pencil size={15} /> Change
        </Button>
      </div>
      {open && (
        <Editor
          title="Questions without a sender"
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
