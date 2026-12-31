import { ChevronDown, GripVertical, Pencil, Plus, Trash2 } from "lucide-react";
import { Fragment, type PointerEvent, type ReactNode, useContext, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useSearchParams } from "react-router";
import { type Config, samePath, useDraft, useEdit, useReferences, useRename, useRights } from "./api";
import { Replaced, useGlobal } from "./central";
import { Editor, type Field, type Item } from "./form";
import { Making } from "./making";
import { Button, Cell, Dialog, IconButton, Notice, PageHead, Panel, Table, Tag } from "./ui";
import { live } from "./scope";

type Name = { [K in keyof Config]-?: NonNullable<Config[K]> extends unknown[] ? K : never }[keyof Config] | "webFirewall.profiles" | "securityCheck.accepted";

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
  about: string;
  noun: string;
  keyField?: string;
  ordered?: boolean;
  /**
   * Shows entries with the same title together. Only for entries that never compete
   * with those of another title, because the order between the groups is not visible.
   */
  group?: (item: Item) => string;
  /** The groups there can be, by what group returns. They show even without entries, each with a button to add one. */
  groups?: Record<string, { title: string; about: string; fresh: Item }>;
  columns: Column[];
  fields: Field[];
  fresh: () => Item;
  empty: string;
  /** The collection is a section of another page. */
  part?: boolean;
  children?: ReactNode;
  /** Opens the dialog for a new entry with these values, once. */
  prefill?: Item;
  onPrefilled?: () => void;
  /** The page already has another main button. */
  minor?: boolean;
  /** More about an entry, in its dialog. */
  note?: (item: Item) => ReactNode;
  /** Another dialog for adding, instead of the form with all fields. It saves by itself. */
  adder?: (x: { config: Config; onClose: () => void; onDone: (name: string) => void }) => ReactNode;
  /** For fields that are not settings of the entry as they are. */
  convert?: { in: (item: Item) => Item; out: (item: Item) => Item };
};

const asIs = { in: (i: Item) => i, out: (i: Item) => i };

/** A page that lists and edits one collection of the draft. */
export function CollectionPage({ name, title, about, noun, keyField = "name", ordered, group, groups: kinds, columns: all, fields, fresh, empty, part, children, minor, note, prefill, onPrefilled, adder, convert = asIs }: CollectionProps) {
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
  // The search leads here with the name of an entry.
  const [query, setQuery] = useSearchParams();
  const wanted = query.get("open");
  const list = draft.data && listOf(draft.data.config, name);
  const path = name.split(".");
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
  if (making && making.kind !== name) return children;
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config, problems, changes } = draft.data;
  const items = listOf(config, name);
  const change = (f: (list: Item[]) => void) => edit.mutateAsync((c) => f(listOf(c, name, true)));
  const move = (from: number, to: number) => {
    const same = items.flatMap((x, i) => (group?.(x) === group?.(items[from]!) ? i : []));
    setSaid(`${String(items[from]?.[keyField])} is now ${same.indexOf(to) + 1} of ${same.length}`);
    void change((l) => void l.splice(to, 0, ...l.splice(from, 1))).catch(() => {}); // the page shows why
  };
  const remove = (key: string) => change((l) => void l.splice(l.findIndex((x) => x[keyField] === key), 1));
  const add = operate && (
    <Button look={part || minor ? "plain" : "main"} onClick={() => setOpen({ item: fresh(), at: -1 })}>
      <Plus size={16} /> Add {noun}
    </Button>
  );
  // A menu of another page asks for a new entry.
  if (making && adder) return createPortal(adder({ config, onClose: () => making.onDone(), onDone: making.onDone }), document.body);
  if (making)
    return createPortal(
      <Editor
        title={`Add ${noun}`}
        fields={fields}
        initial={convert.in({ ...fresh(), ...making.with })}
        config={config}
        keyField={keyField}
        taken={items.map((x) => String(x[keyField]))}
        onClose={() => making.onDone()}
        onSave={async (item) => {
          await change((l) => void l.push(convert.out(item)));
          // It may have become something else that the menu does not take.
          if (Object.entries(making.with ?? {}).every(([k, v]) => item[k] === v)) making.onDone(String(item[keyField]));
        }}
      />,
      document.body,
    );
  const words = search.trim().toLowerCase();
  const found = items.flatMap((x, i) => (!words || JSON.stringify(Object.values(x)).toLowerCase().includes(words) ? i : []));
  const titles = [...new Set([...Object.keys((!words && kinds) || {}), ...found.map((i) => group?.(items[i]!) ?? "")])];
  const groups = titles.map((title) => ({ title, of: found.filter((i) => (group?.(items[i]!) ?? "") === title) }));
  const plural = noun.endsWith("y") ? `${noun.slice(0, -1)}ies` : `${noun}s`;
  const general = problems.filter((p) => p.path.length === path.length && samePath(p.path, path));
  return (
    <>
      {part ? (
        <div className="mt-6 mb-3 flex flex-wrap items-center justify-between gap-4">
          <div className="min-w-0">
            <h2 className="text-lg font-semibold">{title}</h2>
            <p className="mt-1 max-w-2xl text-sm text-soft">{about}</p>
          </div>
          {add}
        </div>
      ) : (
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
      {(items.length > 8 || search) && (
        <input aria-label={`Search ${plural}`} type="search" className="field mb-3 max-w-md" placeholder="Search" value={search} onChange={(e) => setSearch(e.target.value)} />
      )}
      <Panel>
        <Table filtered head={[...(ordered ? ["Order"] : []), ...columns.map((c) => c.head), ""]} empty={words ? "Nothing matches." : empty}>
          {groups.map(({ title, of }) => (
            <Fragment key={title}>
              {group && (
                <tr data-group={title}>
                  <td colSpan={columns.length + (ordered ? 2 : 1)} className={`bg-raised ${kinds ? "py-1!" : "py-2!"}`}>
                    <div className="flex items-center justify-between gap-3">
                    <button type="button" aria-expanded={!folded.includes(title)} className="flex min-w-0 flex-wrap items-center gap-x-2 text-left font-medium text-ink" onClick={() => setFolded(folded.includes(title) ? folded.filter((f) => f !== title) : [...folded, title])}>
                      <ChevronDown size={16} aria-hidden className={folded.includes(title) ? "-rotate-90" : ""} />
                      {kinds?.[title]?.title ?? title}
                      <span className="text-xs font-normal text-soft">{kinds ? of.length || "" : of.length === 1 ? `1 ${noun}` : `${of.length} ${plural}`}</span>
                      {kinds?.[title] && <span className="text-xs font-normal text-soft">{kinds[title].about}</span>}
                    </button>
                    {operate && kinds?.[title] && (
                      <Button look="quiet" className="py-1.5!" aria-label={`Add ${noun}: ${kinds[title].title}`} onClick={() => setOpen({ item: { ...fresh(), ...kinds[title]!.fresh }, at: -1 })}>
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
              <tr key={key} data-order={i} className={item.disabled ? "opacity-55" : ""}>
                {ordered && (
                  <Cell className="w-0 pr-0!">
                    <span className="flex items-center gap-1">
                      {operate && !central && !words && of.length > 1 && <Handle name={key} at={n} of={of} busy={edit.isPending} onMove={(to) => move(i, to)} />}
                      <span className="text-xs text-soft tabular-nums">{(group ? items.slice(0, i).filter((x) => group(x) === title).length : i) + 1}</span>
                    </span>
                  </Cell>
                )}
                {columns.map((c, j) => (
                  <Cell key={c.head}>
                    {j === 0 && touched ? (
                      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                        <div>{c.cell(item, config)}</div>
                        <Tag tone="warn">edited</Tag>
                      </div>
                    ) : (
                      c.cell(item, config)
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
                ))}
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
          ))}
        </Table>
        <p role="status" className="sr-only">
          {said}
        </p>
      </Panel>
      {children}
      {leaving && <Removal collection={name} name={leaving} noun={noun} onClose={() => setLeaving("")} onRemove={() => remove(leaving)} />}
      {open && open.at < 0 && adder && adder({ config, onClose: () => setOpen(null), onDone: () => setOpen(null) })}
      {open && !(open.at < 0 && adder) && (
        <Editor
          title={open.at < 0 ? `Add ${noun}` : `Edit ${noun} ${String(open.item[keyField])}`}
          fields={open.at < 0 ? fields : fields.map((f) => (f.key === keyField ? { ...f, help: "A new name also goes into everything that uses it" } : f))}
          initial={convert.in(open.item)}
          config={config}
          problems={problems}
          path={open.at < 0 ? [] : [...path, String(open.item[keyField])]}
          keyField={keyField}
          taken={items.filter((x) => x !== open.item).map((x) => String(x[keyField]))}
          onClose={() => setOpen(null)}
          onSave={async (edited) => {
            const item = convert.out(edited);
            const old = open.item[keyField];
            await change((l) => {
              const i = open.at < 0 ? -1 : l.findIndex((x) => x[keyField] === old);
              if (i < 0) l.push(item);
              else l[i] = { ...item, [keyField]: old };
            });
            if (open.at >= 0 && item[keyField] !== old) await rename.mutateAsync({ collection: name, from: String(old), to: String(item[keyField]) });
          }}
        >
          {note?.(open.item)}
          {open.at >= 0 && <Uses collection={name} name={String(open.item[keyField])} />}
        </Editor>
      )}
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

/** Lists the settings that name an entry. */
export function Uses({ collection, name }: { collection: string; name: string }) {
  const uses = useReferences(collection, name);
  if (!uses.data?.length) return null;
  return (
    <details className="text-sm">
      <summary className="cursor-pointer text-soft">Used in {uses.data.length === 1 ? "one place" : `${uses.data.length} places`}</summary>
      <UseList paths={uses.data.map((r) => r.path)} />
    </details>
  );
}

const UseList = ({ paths }: { paths: string[][] }) => (
  <ul className="mt-2 max-h-60 space-y-1 overflow-y-auto font-mono text-sm break-words">
    {paths.map((p, i) => (
      <li key={i}>{p.join(" › ")}</li>
    ))}
  </ul>
);

/** Deletes an entry at once when nothing uses it, and asks otherwise. */
export function Removal({ collection, name, noun, onRemove, onClose }: { collection: string; name: string; noun: string; onRemove: () => Promise<unknown>; onClose: () => void }) {
  const uses = useReferences(collection, name);
  const started = useRef(false);
  const remove = () => {
    if (started.current) return;
    started.current = true;
    // The page shows what went wrong.
    void onRemove().catch(() => {});
    onClose();
  };
  const free = uses.isError || uses.data?.length === 0;
  useEffect(() => {
    if (free) remove();
  });
  if (!uses.data?.length) return null;
  return (
    <Dialog title={`Delete ${noun} ${name}?`} onClose={onClose}>
      <p className="text-sm">These settings still use it. You cannot commit until they name something else:</p>
      <UseList paths={uses.data.map((r) => r.path)} />
      <div className="mt-5 flex justify-end gap-2 border-t border-line pt-5">
        <Button onClick={onClose}>Cancel</Button>
        <Button look="main" onClick={remove}>
          Delete anyway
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
