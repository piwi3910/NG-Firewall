import { ArrowDown, ArrowUp, Pencil, Plus, Trash2 } from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { type Config, samePath, useDraft, useEdit, useReferences, useRename, useRights } from "./api";
import { Replaced, useGlobal } from "./central";
import { Editor, type Field, type Item } from "./form";
import { Button, Cell, Dialog, IconButton, Notice, PageHead, Panel, Table, Tag } from "./ui";
import { live } from "./scope";

type Name = { [K in keyof Config]-?: NonNullable<Config[K]> extends unknown[] ? K : never }[keyof Config];

export type Column = { head: string; cell: (item: Item, config: Config) => ReactNode; /** Only for a firewall, as a shared configuration has no state. */ live?: boolean };

export type CollectionProps = {
  name: Name;
  title: string;
  about: string;
  noun: string;
  keyField?: string;
  ordered?: boolean;
  columns: Column[];
  fields: Field[];
  fresh: () => Item;
  empty: string;
  /** The collection is a section of another page. */
  part?: boolean;
  children?: ReactNode;
  /** The page already has another main button. */
  minor?: boolean;
};

/** A page that lists and edits one collection of the draft. */
export function CollectionPage({ name, title, about, noun, keyField = "name", ordered, columns: all, fields, fresh, empty, part, children, minor }: CollectionProps) {
  const draft = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const global = useGlobal();
  const rename = useRename();
  const columns = all.filter((c) => live || !c.live);
  const [open, setOpen] = useState<{ item: Item; at: number } | null>(null);
  const [leaving, setLeaving] = useState("");
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config, problems, changes } = draft.data;
  const items = (config[name] ?? []) as unknown as Item[];
  const change = (f: (list: Item[]) => void) => edit.mutateAsync((c) => f(((c[name] as unknown) ??= []) as Item[]));
  const move = (from: number, to: number) => change((l) => void l.splice(to, 0, ...l.splice(from, 1)));
  const remove = (key: string) => change((l) => void l.splice(l.findIndex((x) => x[keyField] === key), 1));
  const add = operate && (
    <Button look={part || minor ? "plain" : "main"} onClick={() => setOpen({ item: fresh(), at: -1 })}>
      <Plus size={16} /> Add {noun}
    </Button>
  );
  const general = problems.filter((p) => p.path[0] === name && p.path.length === 1);
  return (
    <>
      {part ? (
        <div className="mt-10 mb-4 flex flex-wrap items-center justify-between gap-4">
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
      <Panel>
        <Table head={[...columns.map((c) => c.head), ""]} empty={empty}>
          {items.map((item, i) => {
            const key = String(item[keyField]);
            const central = global.paths.some((p) => p.length === 2 && samePath(p, [name, key]));
            const own = problems.filter((p) => samePath(p.path, [name, key]));
            const touched = changes.some((c) => samePath(c.path, [name, key]));
            return (
              <tr key={`${key}-${i}`} className={item.disabled ? "opacity-55" : ""}>
                {columns.map((c, j) => (
                  <Cell key={c.head}>
                    {c.cell(item, config)}
                    {j === 0 && central && (
                      <div className="mt-1.5">
                        <Tag>from the central server</Tag>
                        <Replaced own={global.own([name, key])} />
                      </div>
                    )}
                    {j === 0 && touched && (
                      <div className="mt-1.5">
                        <Tag tone="warn">edited</Tag>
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
                    {ordered && (
                      <>
                        <IconButton label={`Move ${key} up`} disabled={i === 0 || edit.isPending} onClick={() => move(i, i - 1)}>
                          <ArrowUp size={16} />
                        </IconButton>
                        <IconButton label={`Move ${key} down`} disabled={i === items.length - 1 || edit.isPending} onClick={() => move(i, i + 1)}>
                          <ArrowDown size={16} />
                        </IconButton>
                      </>
                    )}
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
        </Table>
      </Panel>
      {children}
      {leaving && <Removal collection={name} name={leaving} noun={noun} onClose={() => setLeaving("")} onRemove={() => remove(leaving)} />}
      {open && (
        <Editor
          title={open.at < 0 ? `Add ${noun}` : `Edit ${noun} ${String(open.item[keyField])}`}
          fields={open.at < 0 ? fields : fields.map((f) => (f.key === keyField ? { ...f, help: "A new name also goes into everything that uses it" } : f))}
          initial={open.item}
          config={config}
          problems={problems}
          path={open.at < 0 ? [] : [name, String(open.item[keyField])]}
          keyField={keyField}
          taken={items.filter((x) => x !== open.item).map((x) => String(x[keyField]))}
          onClose={() => setOpen(null)}
          onSave={async (item) => {
            const old = open.item[keyField];
            await change((l) => {
              const i = open.at < 0 ? -1 : l.findIndex((x) => x[keyField] === old);
              if (i < 0) l.push(item);
              else l[i] = { ...item, [keyField]: old };
            });
            if (open.at >= 0 && item[keyField] !== old) await rename.mutateAsync({ collection: name, from: String(old), to: String(item[keyField]) });
          }}
        >
          {open.at >= 0 && <Uses collection={name} name={String(open.item[keyField])} />}
        </Editor>
      )}
    </>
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
