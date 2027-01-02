import { ChevronDown, GripVertical, Pencil, Plus, Trash2 } from "lucide-react";
import { Fragment, type PointerEvent, type ReactNode, useContext, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { client, type Config, type Problem, drop, samePath, take, useDraft, textOf, useDeleteWorkload, useEdit, useReferences, useRename, useReplace, useRights } from "./api";
import { Replaced, useGlobal } from "./central";
import { Changes } from "./commit";
import { KeepOrErase } from "./data";
import { Editor, type Field, type Item, NewEntry } from "./form";
import { type About, Help } from "./help";
import { knownAddresses, knownFileTypes } from "./known";
import { type Kind, Makers, Making, nouns, type Place, Places } from "./making";
import { Select } from "./picker";
import { Button, Cell, Dialog, IconButton, Notice, PageHead, Panel, Table, Tag } from "./ui";
import { live } from "./scope";
import { profilesOf } from "./storage";
import { offRow, setOff, Turn } from "./turn";

type Name = { [K in keyof Config]-?: NonNullable<Config[K]> extends unknown[] ? K : never }[keyof Config] | "webFirewall.profiles" | "securityCheck.accepted" | "aiGateway.providers" | "aiGateway.models" | "aiGateway.profiles" | "aiGateway.rules" | "aiGateway.promptClasses" | "aiGateway.toolServers" | "dnsFilter.lists" | "dnsFilter.groups" | "dnsFilter.rewrites" | "dnsFilter.upstreams" | "dnsFilter.forwardZones" | "watchdog.rules" | "quarantine.rules" | "quarantine.overrides" | "workloadBackup.destinations" | "workloadBackup.schedules";

/** The list with this name, which can be a part of something else. With make it is there to change. */
export function listOf(config: Config, name: string, make = false): Item[] {
  let at = config as unknown as Item;
  const path = name.split(".");
  for (const part of path.slice(0, -1)) at = ((make ? (at[part] ??= {}) : at[part]) ?? {}) as Item;
  const last = path.at(-1)!;
  return ((make ? (at[last] ??= []) : at[last]) ?? []) as Item[];
}

export type Column = { head: string; cell: (item: Item, config: Config) => ReactNode; /** Only for a firewall, as a shared configuration has no state. */ live?: boolean };

export type CollectionProps = {
  name: Name;
  title: string;
  /** What the title does not say, in one short line. */
  about?: About;
  noun: string;
  keyField?: string;
  ordered?: boolean;
  /**
   * Shows entries with the same title together. Only for entries that never compete
   * with those of another title, because the order between the groups is not visible.
   */
  group?: (item: Item) => string;
  /** The groups there can be, by what group returns. They show even without entries, each with a button to add one. */
  groups?: Record<string, { title: string; about: About; fresh: Item }>;
  /**
   * Groups of entries that are not in this list but work like its own, such as those that every firewall has. They come first.
   * With path, which says where an entry is, its own dialog opens here. makes are the kinds that can be added.
   */
  others?: { key: string; title: string; about: About; of: (config: Config) => Item[]; path?: (item: Item) => string[]; makes?: Kind[] }[];
  columns: Column[];
  fields: Field[];
  fresh: () => Item;
  empty: string;
  /** The collection is a section of another page. */
  part?: boolean;
  /** What the firewall does now, above the list. */
  top?: ReactNode;
  children?: ReactNode;
  /** Opens the dialog for a new entry with these values, once. */
  prefill?: Item;
  onPrefilled?: () => void;
  /** The page already has another main button. */
  minor?: boolean;
  /** More about an entry, in its dialog. */
  note?: (item: Item) => ReactNode;
  /** What its dialog can do with the entry as it is now, before it is saved. */
  tools?: (item: Item) => ReactNode;
  /** What the search finds an entry by, besides its settings. */
  known?: (item: Item) => string | undefined;
  /** Another dialog for adding, instead of the form with all fields. It saves by itself. */
  adder?: (x: { config: Config; onClose: () => void; onDone: (name: string) => void }) => ReactNode;
  /** For fields that are not settings of the entry as they are. */
  convert?: { in: (item: Item, config: Config) => Item; out: (item: Item) => Item };
  /** Changes in other places that saving an entry makes, by what its form said. */
  also?: (config: Config, item: Item) => void;
  /** Where a problem shows here, if it is about a setting that also saves in another place. */
  problem?: (p: Problem) => Problem;
};

const asIs = { in: (i: Item) => i, out: (i: Item) => i };

/** A page that lists and edits one collection of the draft. */
export function CollectionPage({ name, title, about, noun, keyField = "name", ordered, group, groups: kinds, others, columns: all, fields, fresh, empty, part, top, children, minor, note, tools, known, prefill, onPrefilled, adder, convert = asIs, also, problem }: CollectionProps) {
  const draft = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const global = useGlobal();
  const rename = useRename();
  const columns = all.filter((c) => live || !c.live);
  const [open, setOpen] = useState<{ item: Item; at: number } | null>(null);
  const [leaving, setLeaving] = useState("");
  const [search, setSearch] = useState("");
  const [folded, setFolded] = useState<string[]>([]);
  const [said, setSaid] = useState("");
  const making = useContext(Making);
  const maker = useContext(Makers);
  const find = useContext(Places);
  const [adding, setAdding] = useState<Kind | null>(null);
  const [visiting, setVisiting] = useState<string[] | null>(null);
  // The search leads here with the name of an entry.
  const [query, setQuery] = useSearchParams();
  const wanted = query.get("open");
  const list = draft.data && listOf(draft.data.config, name);
  const path = name.split(".");
  const switches = fields.some((f) => f.key === "disabled");
  useEffect(() => {
    if (making || !list || !wanted?.startsWith(`${name}:`)) return;
    const at = list.findIndex((x) => `${name}:${String(x[keyField])}` === wanted);
    if (at >= 0 && operate && !global.paths.some((p) => p.length === path.length + 1 && samePath(p, [...path, wanted.slice(name.length + 1)]))) setOpen({ item: list[at]!, at });
    else setSearch(wanted.slice(name.length + 1));
    setQuery((q) => (q.delete("open"), q), { replace: true });
  }, [wanted, !list]);
  useEffect(() => {
    if (making || !prefill || !draft.data) return;
    if (operate) setOpen({ item: { ...fresh(), ...prefill }, at: -1 });
    onPrefilled?.();
  }, [Boolean(prefill), !draft.data]);
  // Another dialog asks for the one of this entry. Once the entry is gone, there is nothing to show.
  const visited = making?.kind === name ? making.at?.[0] : undefined;
  const gone = visited !== undefined && !!list && !list.some((x) => String(x[keyField]) === visited);
  useEffect(() => {
    if (gone) making?.onDone();
  }, [gone]);
  if (making && making.kind !== name) return children;
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config, changes } = draft.data;
  const problems = problem ? draft.data.problems.map(problem) : draft.data.problems;
  const items = listOf(config, name);
  const change = (f: (list: Item[]) => void) => edit.mutateAsync((c) => f(listOf(c, name, true)));
  const insert = (item: Item) =>
    edit.mutateAsync((c) => {
      listOf(c, name, true).push(convert.out(item));
      also?.(c, item);
    });
  const move = (from: number, to: number) => {
    const same = items.flatMap((x, i) => (group?.(x) === group?.(items[from]!) ? i : []));
    setSaid(`${String(items[from]?.[keyField])} is now ${same.indexOf(to) + 1} of ${same.length}`);
    void change((l) => void l.splice(to, 0, ...l.splice(from, 1))).catch(() => {}); // the page shows why
  };
  const remove = (key: string) => change((l) => drop(l, (x) => String(x[keyField]) === key));
  // A shared configuration has nothing that the firewall could follow.
  const Gone = live && (name === "containers" || name === "virtualMachines") ? Leaving : Removal;
  const add = operate && (
    <Button look={part || minor ? "plain" : "main"} onClick={() => setOpen({ item: fresh(), at: -1 })}>
      <Plus size={16} /> Add {noun}
    </Button>
  );
  const store = async (old: string, edited: Item) => {
    const item = convert.out(edited);
    await edit.mutateAsync((c) => {
      const l = listOf(c, name, true);
      const i = l.findIndex((x) => String(x[keyField]) === old);
      // A dialog opened from this one can have deleted it. Saving must not bring it back.
      if (i < 0) throw new Error(`The ${noun} ${old} does not exist any more. Close this and add it again if you still need it.`);
      l[i] = { ...item, [keyField]: l[i]![keyField] };
      also?.(c, { ...edited, [keyField]: old });
    });
    if (item[keyField] !== old) await rename.mutateAsync({ collection: name, from: old, to: String(item[keyField]) });
  };
  const renaming = (item: Item) => {
    // The system names the ports. Another name means another port.
    const port = name === "interfaces" && item.type === "ethernet";
    return fields.map((f) => (f.key === keyField ? { ...f, help: port ? "The system gives a port its name. For a name of your own, use the description" : "A new name also goes into everything that uses it" } : f));
  };
  const entry = (item: Item, onClose: () => void, onDelete?: () => void) => {
    const key = String(item[keyField]);
    const now = items.find((x) => String(x[keyField]) === key);
    return (
      <Editor
        title={`Edit ${noun} ${key}`}
        fields={renaming(item)}
        initial={convert.in(item, config)}
        stored={now && convert.in(now, config)}
        config={config}
        problems={problems}
        path={[...path, key]}
        keyField={keyField}
        taken={items.map((x) => String(x[keyField])).filter((k) => k !== key)}
        onClose={onClose}
        onSave={(edited) => store(key, edited)}
        onDelete={onDelete}
        tools={tools}
      >
        {note?.(item)}
        <Uses collection={name} name={key} />
      </Editor>
    );
  };
  if (making && visited !== undefined) {
    const item = items.find((x) => String(x[keyField]) === visited);
    if (!item) return null;
    return createPortal(
      <>
        {entry(item, () => making.onDone(), () => setLeaving(visited))}
        {leaving && <Gone collection={name} name={leaving} noun={noun} onClose={() => setLeaving("")} onRemove={() => remove(leaving)} />}
      </>,
      document.body,
    );
  }
  // A menu of another page asks for a new entry.
  if (making && adder) return createPortal(adder({ config, onClose: () => making.onDone(), onDone: making.onDone }), document.body);
  if (making)
    return createPortal(
      <Editor
        title={`Add ${noun}`}
        fields={fields}
        initial={convert.in({ ...fresh(), ...making.with }, config)}
        config={config}
        keyField={keyField}
        of={name}
        tools={tools}
        taken={items.map((x) => String(x[keyField]))}
        onClose={() => making.onDone()}
        onSave={async (item) => {
          await insert(item);
          // It may have become something else that the menu does not take.
          if (Object.entries(making.with ?? {}).every(([k, v]) => item[k] === v)) making.onDone(String(item[keyField]));
        }}
      />,
      document.body,
    );
  const words = search.trim().toLowerCase();
  const found = items.flatMap((x, i) => (!words || `${textOf(x)} ${known?.(x) ?? ""}`.toLowerCase().includes(words) ? i : []));
  const titles = [...new Set([...Object.keys((!words && kinds) || {}), ...found.map((i) => group?.(items[i]!) ?? "")])];
  const groups = titles.map((title) => ({ title, of: found.filter((i) => (group?.(items[i]!) ?? "") === title) }));
  const standing = (others ?? [])
    .map((o) => {
      const of = o.of(config).filter((x) => !words || textOf(x).toLowerCase().includes(words));
      // Those that nobody can change are open while there is nothing else to see. The search opens all where it finds something.
      const open = Boolean(words) || (o.path ? of.length <= 15 : items.length === 0) !== folded.includes(o.key);
      return { ...o, of, open, adds: operate ? (o.makes ?? []).filter((k) => maker(k)) : [] };
    })
    .filter((o) => o.of.length > 0 || (!words && o.adds.length > 0));
  const visit = visiting && find(visiting);
  const plural = noun.endsWith("y") ? `${noun.slice(0, -1)}ies` : `${noun}s`;
  const general = problems.filter((p) => p.path.length === path.length && samePath(p.path, path));
  return (
    <>
      {!part && (
        <PageHead title={title} about={about}>
          {add}
        </PageHead>
      )}
      <div className="mb-4 space-y-2 empty:hidden">
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        {general.map((p) => (
          <Notice key={p.message} tone="bad">
            {p.message}
          </Notice>
        ))}
      </div>
      {(items.length > 8 || others || search) && (
        <input aria-label={`Search ${plural}`} type="search" className="field mb-3 max-w-md" placeholder="Search" value={search} onChange={(e) => setSearch(e.target.value)} />
      )}
      {top}
      <Panel {...(part ? { title, about, actions: add, className: "mt-4" } : top ? { title: `Configured ${/^[A-Z]{2}/.test(title) ? title : title[0]!.toLowerCase() + title.slice(1)}` } : {})}>
        <Table filtered head={[...(ordered ? ["Order"] : []), ...columns.map((c) => c.head), ""]} empty={words ? "Nothing matches." : empty}>
          {[...standing.map((o) => (
            <Fragment key={o.key}>
              <tr data-group={o.key}>
                <td colSpan={columns.length + (ordered ? 2 : 1)} className="bg-raised py-1!">
                  <div className="flex items-center justify-between gap-3">
                  <span className="flex min-w-0 items-center gap-2">
                  <button type="button" aria-expanded={o.open} className="flex min-w-0 flex-wrap items-center gap-x-2 py-1.5 text-left font-medium text-ink" onClick={() => setFolded(folded.includes(o.key) ? folded.filter((f) => f !== o.key) : [...folded, o.key])}>
                    <ChevronDown size={16} aria-hidden className={o.open ? "" : "-rotate-90"} />
                    {o.title}
                    <span className="text-xs font-normal text-soft">{o.of.length || ""}</span>
                  </button>
                  <Help title={o.title} about={o.about} />
                  </span>
                  {o.adds.length > 0 && (
                    <span className="flex flex-wrap justify-end">
                      {o.adds.map((kind) => (
                        <Button key={kind} look="quiet" onClick={() => setAdding(kind)}>
                          <Plus size={16} /> Add {nouns[kind]}
                        </Button>
                      ))}
                    </span>
                  )}
                  </div>
                </td>
              </tr>
              {o.open && o.of.map((item) => {
                const key = String(item[keyField]);
                const at = o.path?.(item);
                const central = at && global.paths.some((p) => p.length === at.length && samePath(p, at));
                return (
                  <tr key={key}>
                    {ordered && <Cell> </Cell>}
                    {columns.map((c, j) => (
                      <Cell key={c.head}>
                        {j === 0 && at && changes.some((x) => samePath(x.path, at)) ? <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1"><div>{c.cell(item, config)}</div><Tag tone="warn">edited</Tag></div> : c.cell(item, config)}
                        {j === 0 && central && <div className="mt-1.5"><Tag>from the central server</Tag></div>}
                      </Cell>
                    ))}
                    <Cell className="w-0 py-1">
                      {at && operate && !central && find([...at, keyField]) && (
                        <div className="flex justify-end">
                          <IconButton label={`Edit ${key}`} onClick={() => setVisiting([...at, keyField])}>
                            <Pencil size={16} />
                          </IconButton>
                        </div>
                      )}
                    </Cell>
                  </tr>
                );
              })}
            </Fragment>
          )),
          ...groups.map(({ title, of }) => (
            <Fragment key={title}>
              {group && (
                <tr data-group={title}>
                  <td colSpan={columns.length + (ordered ? 2 : 1)} className={`bg-raised ${kinds ? "py-1!" : "py-2!"}`}>
                    <div className="flex items-center justify-between gap-3">
                    <span className="flex min-w-0 items-center gap-2">
                    <button type="button" aria-expanded={!folded.includes(title)} className="flex min-w-0 flex-wrap items-center gap-x-2 text-left font-medium text-ink" onClick={() => setFolded(folded.includes(title) ? folded.filter((f) => f !== title) : [...folded, title])}>
                      <ChevronDown size={16} aria-hidden className={folded.includes(title) ? "-rotate-90" : ""} />
                      {kinds?.[title]?.title ?? title}
                      <span className="text-xs font-normal text-soft">{kinds ? of.length || "" : of.length === 1 ? `1 ${noun}` : `${of.length} ${plural}`}</span>
                    </button>
                    {kinds?.[title] && <Help title={kinds[title].title} about={kinds[title].about} />}
                    </span>
                    {operate && kinds?.[title] && (
                      <Button look="quiet" aria-label={`Add ${noun}: ${kinds[title].title}`} onClick={() => setOpen({ item: { ...fresh(), ...kinds[title]!.fresh }, at: -1 })}>
                        <Plus size={16} /> Add
                      </Button>
                    )}
                    </div>
                  </td>
                </tr>
              )}
              {(group && folded.includes(title) ? [] : of).map((i, n) => {
            const item = items[i]!;
            const key = String(item[keyField]);
            const central = global.paths.some((p) => p.length === path.length + 1 && samePath(p, [...path, key]));
            const own = problems.filter((p) => samePath(p.path, [...path, key]));
            const touched = changes.some((c) => samePath(c.path, [...path, key]));
            return (
              <tr key={key} data-order={i} className={offRow(item.disabled)}>
                {ordered && (
                  <Cell className="w-0 pr-0!">
                    <span className="flex items-center gap-1">
                      {operate && !central && !words && of.length > 1 && <Handle name={key} at={n} of={of} busy={edit.isPending} onMove={(to) => move(i, to)} />}
                      <span className="text-xs text-soft tabular-nums">{(group ? items.slice(0, i).filter((x) => group(x) === title).length : i) + 1}</span>
                    </span>
                  </Cell>
                )}
                {columns.map((c, j) => {
                  const shown = j === 0 && touched ? (
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                      <div>{c.cell(item, config)}</div>
                      <Tag tone="warn">edited</Tag>
                    </div>
                  ) : (
                    c.cell(item, config)
                  );
                  return (
                  <Cell key={c.head}>
                    {j === 0 && switches ? (
                      <Turn name={key} off={!!item.disabled} path={[...path, key]} disabled={!operate || central || edit.isPending} onTurn={(off) => void change((l) => l.filter((x) => String(x[keyField]) === key).forEach((x) => setOff(x, off))).catch(() => {})}>
                        {shown}
                      </Turn>
                    ) : (
                      shown
                    )}
                    {j === 0 && central && (
                      <div className="mt-1.5">
                        <Tag>from the central server</Tag>
                        <Replaced own={global.own([...path, key])} />
                      </div>
                    )}
                    {j === 0 &&
                      own.map((p) => (
                        <p key={p.message} className="mt-1 max-w-sm text-xs text-bad">
                          {p.message}
                        </p>
                      ))}
                  </Cell>
                  );
                })}
                <Cell className="w-0 py-1">
                  <div className={operate && !central ? "flex justify-end" : "hidden"}>
                    <IconButton label={`Edit ${key}`} onClick={() => setOpen({ item, at: i })}>
                      <Pencil size={16} />
                    </IconButton>
                    <IconButton label={`Delete ${key}`} disabled={edit.isPending} onClick={() => setLeaving(key)}>
                      <Trash2 size={16} />
                    </IconButton>
                  </div>
                </Cell>
              </tr>
            );
              })}
            </Fragment>
          ))]}
        </Table>
        <p role="status" className="sr-only">
          {said}
        </p>
      </Panel>
      {children}
      {adding && <NewEntry make={{ kind: adding }} onDone={() => setAdding(null)} />}
      {visit && <Visit key={visiting.join("/")} place={visit} path={visiting} onDone={() => setVisiting(null)} />}
      {leaving && <Gone collection={name} name={leaving} noun={noun} onClose={() => setLeaving("")} onRemove={() => remove(leaving)} />}
      {open && open.at < 0 && adder && adder({ config, onClose: () => setOpen(null), onDone: () => setOpen(null) })}
      {open && open.at < 0 && !adder && (
        <Editor title={`Add ${noun}`} fields={fields} initial={convert.in(open.item, config)} config={config} problems={problems} keyField={keyField} of={name} tools={tools} taken={items.map((x) => String(x[keyField]))} onClose={() => setOpen(null)} onSave={insert}>
          {note?.(open.item)}
        </Editor>
      )}
      {open && open.at >= 0 && entry(open.item, () => setOpen(null))}
    </>
  );
}

/**
 * Drags the row it is in to another place, also with a finger. With the keyboard,
 * the arrow keys move the row. of are the places it can go to, at is its own among them.
 */
export function Handle({ name, at, of, busy, onMove }: { name: string; at: number; of: number[]; busy: boolean; onMove: (to: number) => void }) {
  const drag = useRef<{ row: HTMLElement; rows: HTMLElement[]; to: number } | null>(null);
  const over = (e: PointerEvent) => {
    const d = drag.current;
    if (!d) return;
    const by = e.clientY < 110 ? -12 : e.clientY > window.innerHeight - 60 ? 12 : 0;
    if (by) {
      d.row.closest(".az-list")?.scrollBy(0, by);
      window.scrollBy(0, by);
    }
    // Its place is after all the others whose middle is above the pointer.
    const others = d.rows.filter((r) => r !== d.row);
    d.to = others.filter((r) => r.getBoundingClientRect().top + r.offsetHeight / 2 < e.clientY).length;
    for (const r of d.rows) delete r.dataset.drop;
    if (d.to === at) return;
    if (d.to < others.length) others[d.to]!.dataset.drop = "before";
    else others.at(-1)!.dataset.drop = "after";
  };
  const end = (done: boolean) => {
    const d = drag.current;
    drag.current = null;
    if (!d) return;
    for (const r of d.rows) delete r.dataset.drop;
    delete d.row.dataset.dragged;
    if (done && d.to !== at) onMove(of[d.to]!);
  };
  return (
    <button
      type="button"
      aria-label={`Move ${name}`}
      title="Drag to change the order, or use the arrow keys"
      aria-disabled={busy}
      className="cursor-grab touch-none rounded-sm p-1 text-soft hover:text-ink active:cursor-grabbing"
      onPointerDown={(e) => {
        const row = e.currentTarget.closest("tr");
        if (busy || e.button !== 0 || !row) return;
        const rows = of.flatMap((i) => row.parentElement?.querySelector<HTMLElement>(`:scope > [data-order="${i}"]`) ?? []);
        e.currentTarget.setPointerCapture(e.pointerId);
        drag.current = { row, rows, to: at };
        row.dataset.dragged = "";
      }}
      onPointerMove={over}
      onPointerUp={() => end(true)}
      onPointerCancel={() => end(false)}
      onKeyDown={(e) => {
        if (e.key === "Escape") return end(false);
        const to = e.key === "ArrowUp" ? at - 1 : e.key === "ArrowDown" ? at + 1 : -1;
        if (e.key === "ArrowUp" || e.key === "ArrowDown") e.preventDefault();
        if (!busy && of[to] !== undefined) onMove(of[to]);
      }}
    >
      <GripVertical size={16} aria-hidden />
    </button>
  );
}

/**
 * The dialog of another entry on top of this one, or the page with the setting when it
 * has no dialog. The dialogs below keep what was typed.
 */
function Visit({ place, path, onDone }: { place: Place; path: string[]; onDone: () => void }) {
  const box = useRef<HTMLDivElement>(null);
  const shown = useRef(true);
  useEffect(() => {
    shown.current = true;
    return () => void (shown.current = false);
  }, []);
  // A save that ends after somebody left must not close what is open by then.
  const done = () => {
    if (shown.current) onDone();
  };
  useEffect(() => {
    // Leads to the setting itself.
    const at = (box.current ?? [...document.querySelectorAll("dialog[open]")].at(-1)) as HTMLElement | undefined;
    const part = place.kind ? "" : `[data-part="${CSS.escape(path[0]!)}"] `;
    // The name of the entry can be the same as that of a setting.
    const rest = path.slice(Math.min(place.from ?? 1, path.length - 1));
    const spans = rest.flatMap((_, n) => rest.slice(n).map((_, m) => rest.slice(n, rest.length - m).join(".")));
    const field = spans.map((f) => at?.querySelector(`${part}[data-field="${CSS.escape(f)}"]`)).find(Boolean);
    if (!field) return;
    field.closest("details")?.setAttribute("open", "");
    field.scrollIntoView({ block: "nearest" });
    field.querySelector<HTMLElement>("input, textarea, [aria-haspopup]")?.focus();
  }, []);
  return createPortal(
    // Events pass from here to the form around it, which must not take them for its own.
    <div onSubmit={(e) => e.stopPropagation()}>
      {place.kind ? (
        <div hidden>
          <Making value={{ kind: place.kind, at: place.at, onDone: done }}>{place.page}</Making>
        </div>
      ) : (
        <Dialog wide title={place.label} onClose={done}>
          <div
            ref={box}
            onClickCapture={(e) => {
              // Leaving this page would lose what the dialogs below hold.
              const link = (e.target as HTMLElement).closest<HTMLAnchorElement>("a[href]");
              if (!link || link.target || link.download || link.origin !== window.location.origin) return;
              e.preventDefault();
              e.stopPropagation();
              // The new tab takes over which firewall this one shows. With noopener it would not.
              window.open(link.href, "_blank");
            }}
          >
            <Making value={null}>{place.page}</Making>
          </div>
          <div className="sticky bottom-0 z-10 -mx-6 mt-4 -mb-6 flex items-center justify-between gap-3 border-t border-line bg-raised px-6 py-3">
            <p className="text-sm text-soft">Save each part that you change, then go back.</p>
            <Button onClick={onDone}>Go back</Button>
          </div>
        </Dialog>
      )}
    </div>,
    document.body,
  );
}

/** Lists the settings that name an entry. */
export function Uses({ collection, name }: { collection: string; name: string }) {
  const uses = useReferences(collection, name);
  const [open, setOpen] = useState<string[] | null>(null);
  const paths = (uses.data ?? []).map((r) => r.path);
  if (!paths.length && !open) return null;
  // Also without a place left, what is open stays where it is, or it would lose what somebody typed there.
  return (
    <details className="text-sm" hidden={!paths.length}>
      <summary className="cursor-pointer text-soft">Used in {paths.length === 1 ? "one place" : `${paths.length} places`}</summary>
      <UseList paths={paths} open={open} setOpen={setOpen} />
    </details>
  );
}

/** The same for a cell of a table, in words. Places with the same words stand there once. */
export function UsedIn({ collection, name, say }: { collection: string; name: string; say: (path: string[]) => string }) {
  const uses = useReferences(collection, name);
  const find = useContext(Places);
  const global = useGlobal();
  const [open, setOpen] = useState<string[] | null>(null);
  const places = new Map((uses.data ?? []).map((r) => [say(r.path), r.path]));
  const place = open && find(open);
  return (
    <>
      {places.size === 0 && <span className="text-soft">{uses.isSuccess ? "Nothing yet" : "—"}</span>}
      <ul>
        {[...places].map(([words, path]) => (
          <li key={words}>
            {find(path) && !global.paths.some((g) => samePath(path, g)) ? (
              <button type="button" className="text-left text-link hover:underline" onClick={() => setOpen(path)}>
                {words}
              </button>
            ) : (
              words
            )}
          </li>
        ))}
      </ul>
      {place && <Visit key={open.join("/")} place={place} path={open} onDone={() => setOpen(null)} />}
    </>
  );
}

/** Each place opens what stands there. Its parent holds what is open, because the list can become empty meanwhile. */
function UseList({ paths, open, setOpen }: { paths: string[][]; open: string[] | null; setOpen: (path: string[] | null) => void }) {
  const find = useContext(Places);
  const global = useGlobal();
  const place = open && find(open);
  return (
    <>
      <ul className="mt-2 max-h-60 space-y-1 overflow-y-auto font-mono text-sm break-words empty:hidden">
        {paths.map((p, i) => {
          const central = global.paths.some((g) => samePath(p, g));
          return (
            <li key={i}>
              {!central && find(p) ? (
                <button type="button" className="text-left text-link hover:underline" onClick={() => setOpen(p)}>
                  {p.join(" › ")}
                </button>
              ) : (
                p.join(" › ")
              )}
              {central && <span className="ml-2 font-sans text-xs text-soft">from the central server</span>}
            </li>
          );
        })}
      </ul>
      {place && <Visit key={open.join("/")} place={place} path={open} onDone={() => setOpen(null)} />}
    </>
  );
}

/** What goes with a container or virtual machine, and what still names its address afterwards. */
export function Along({ name, installed, erase, onErase }: { name: string; /** It is an installed app or an imported project. */ installed?: boolean; /** Whether its data goes too. */ erase: boolean; onErase: (erase: boolean) => void }) {
  const draft = useDraft().data;
  const revision = draft?.revision;
  const { data, error } = useQuery({ queryKey: ["removal", name, installed, revision], queryFn: () => take(client.GET("/containers/{name}/removal", { params: { path: { name }, query: { installed } } })) });
  const [open, setOpen] = useState<string[] | null>(null);
  if (error) return <Notice tone="bad">{error.message}</Notice>;
  if (!data) return <p className="text-soft">Looking for what belongs to it…</p>;
  const profiles = draft ? profilesOf(draft.config, name) : [];
  return (
    <div className="space-y-4 text-sm">
      {data.changes.length > 0 ? (
        <>
          <p>This goes with it, also if you made it yourself:</p>
          <div className="max-h-72 overflow-y-auto">
            <Changes list={data.changes} none="" />
          </div>
        </>
      ) : (
        <p>Nothing else in the configuration belongs to it.</p>
      )}
      {data.uses.length > 0 && (
        <div>
          <p>These settings name its address and stay. Change them if you no longer need that:</p>
          <UseList paths={data.uses.map((r) => r.path)} open={open} setOpen={setOpen} />
        </div>
      )}
      <KeepOrErase data={data.data} backups={data.backups} erase={erase} onChange={onErase} />
      {profiles.length > 0 && <Notice tone="info">Its data on {profiles.join(", ")} stays there. Delete it under Storage profiles once this is committed.</Notice>}
      <p className="text-soft">It stops with the next commit.</p>
    </div>
  );
}

/** Asks before a container or virtual machine is deleted, because more goes with it. */
function Leaving({ collection, name, noun, onClose }: { collection: string; name: string; noun: string; onRemove: () => Promise<unknown>; onClose: () => void }) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [erase, setErase] = useState(true);
  const leave = useDeleteWorkload();
  const remove = async () => {
    setBusy(true);
    try {
      await leave.mutateAsync({ list: collection as "containers" | "virtualMachines", name, erase });
      onClose();
    } catch (e) {
      setError((e as Error).message);
      setBusy(false);
    }
  };
  return (
    <Dialog title={`Delete ${noun} ${name}?`} onClose={onClose}>
      {error && (
        <div className="mb-4">
          <Notice tone="bad">{error}</Notice>
        </div>
      )}
      <Along name={name} erase={erase} onErase={setErase} />
      <div className="mt-4 flex justify-end gap-2 border-t border-line pt-4">
        <Button onClick={onClose}>Cancel</Button>
        <Button look="danger" disabled={busy} onClick={() => void remove()}>
          Delete
        </Button>
      </div>
    </Dialog>
  );
}

/** Deletes an entry at once when nothing uses it, and asks otherwise. */
export function Removal({ collection, name, noun, onRemove, onReplaced, onClose }: { collection: string; name: string; noun: string; onRemove: () => Promise<unknown>; /** Another entry took its place. */ onReplaced?: () => void; onClose: () => void }) {
  const uses = useReferences(collection, name);
  const started = useRef(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<string[] | null>(null);
  const draft = useDraft().data;
  const replace = useReplace();
  const [other, setOther] = useState("");
  const others = draft ? [...listOf(draft.config, collection), ...(collection === "addresses" ? knownAddresses(draft.config) : collection === "fileTypes" ? knownFileTypes(draft.config) : [])].map((x) => String(x.name ?? "")).filter((n) => n && n !== name) : [];
  // Somebody who was asked decides, also when nothing uses it any more.
  const asked = useRef(false);
  if (uses.data?.length || (uses.isError && !started.current)) asked.current = true;
  const shown = useRef(true);
  useEffect(() => {
    shown.current = true;
    return () => void (shown.current = false);
  }, []);
  const remove = async (how: () => Promise<unknown> = onRemove) => {
    if (started.current) return;
    started.current = true;
    setBusy(true);
    try {
      await how();
      // Somebody can have closed this meanwhile, and opened the question about another entry.
      if (shown.current) onClose();
    } catch (e) {
      started.current = false;
      asked.current = true;
      setError((e as Error).message);
      setBusy(false);
    }
  };
  const known = uses.isSuccess && !uses.isPlaceholderData;
  const free = !asked.current && known && uses.data.length === 0;
  useEffect(() => {
    if (free) void remove();
  });
  if (!asked.current) return null;
  const left = uses.data ?? [];
  const instead = left.length > 0 && others.includes(other) ? other : "";
  return (
    <Dialog title={`Delete ${noun} ${name}?`} onClose={onClose}>
      {error && (
        <div className="mb-4">
          <Notice tone="bad">{error}</Notice>
        </div>
      )}
      {left.length > 0 ? (
        <p className="text-sm">These settings still use it. Choose what they use instead, or click one to change it:</p>
      ) : uses.isError ? (
        <p className="text-sm">The firewall did not say what uses it: {uses.error.message}</p>
      ) : (
        <p className="text-sm">{known ? "Nothing uses it any more." : "Looking for what uses it…"}</p>
      )}
      <UseList paths={left.map((r) => r.path)} open={open} setOpen={setOpen} />
      {left.length > 0 && others.length > 0 && (
        <label className="mt-4 block text-sm">
          <span className="mb-2 block font-medium text-ink-2">Use instead</span>
          <Select value={other} onChange={setOther} options={[{ value: "", label: "Nothing. I change these settings myself before I commit" }, ...others.map((n) => ({ value: n }))]} />
        </label>
      )}
      <div className="mt-4 flex justify-end gap-2 border-t border-line pt-4">
        <Button onClick={onClose}>Cancel</Button>
        <Button look="main" disabled={busy || (!known && !uses.isError)} onClick={() => void (instead ? remove(() => replace.mutateAsync({ collection, name, with: instead }).then(() => onReplaced?.())) : remove())}>
          {instead ? "Delete and replace" : left.length || uses.isError ? "Delete anyway" : "Delete"}
        </Button>
      </div>
    </Dialog>
  );
}

export const Words = ({ of, any }: { of: unknown; any?: string }) => {
  const list = (of as string[] | undefined) ?? [];
  if (list.length === 0) return <span className="text-soft">{any ?? ""}</span>;
  return (
    <span className="flex max-w-xs flex-wrap gap-1.5">
      {list.slice(0, 6).map((w) => (
        <Tag key={w} mono>
          {w}
        </Tag>
      ))}
      {list.length > 6 && <span className="text-soft">and {list.length - 6} more</span>}
    </span>
  );
};
