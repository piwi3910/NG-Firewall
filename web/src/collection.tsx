import { ArrowDown, ArrowUp, Pencil, Plus, Trash2 } from "lucide-react";
import { type ReactNode, useState } from "react";
import { type Config, samePath, useDraft, useEdit, useRights } from "./api";
import { Replaced, useGlobal } from "./central";
import { Editor, type Field, type Item } from "./form";
import { Button, Cell, IconButton, Notice, PageHead, Panel, Table, Tag } from "./ui";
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
  const columns = all.filter((c) => live || !c.live);
  const [open, setOpen] = useState<{ item: Item; at: number } | null>(null);
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config, problems, changes } = draft.data;
  const items = (config[name] ?? []) as unknown as Item[];
  const change = (f: (list: Item[]) => void) => edit.mutateAsync((c) => f(((c[name] as unknown) ??= []) as Item[]));
  const move = (from: number, to: number) => change((l) => void l.splice(to, 0, ...l.splice(from, 1)));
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
                    <IconButton label={`Delete ${key}`} disabled={edit.isPending} onClick={() => change((l) => void l.splice(l.findIndex((x) => x[keyField] === key), 1))}>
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
      {open && (
        <Editor
          title={open.at < 0 ? `Add ${noun}` : `Edit ${noun} ${String(open.item[keyField])}`}
          fields={open.at < 0 ? fields : fields.map((f) => (f.key === keyField ? { ...f, help: "References to the old name are not changed" } : f))}
          initial={open.item}
          config={config}
          problems={problems}
          path={open.at < 0 ? [] : [name, String(open.item[keyField])]}
          keyField={keyField}
          taken={items.filter((x) => x !== open.item).map((x) => String(x[keyField]))}
          onClose={() => setOpen(null)}
          onSave={(item) =>
            change((l) => {
              const i = open.at < 0 ? -1 : l.findIndex((x) => x[keyField] === open.item[keyField]);
              if (i < 0) l.push(item);
              else l[i] = item;
            })
          }
        />
      )}
    </>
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
