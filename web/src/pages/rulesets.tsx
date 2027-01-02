import { Pencil, Plus, Trash2 } from "lucide-react";
import { Fragment, useContext, useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { Link, useSearchParams } from "react-router";
import { Times } from "../calendar";
import { ahead, big, date, hours, type Period, words } from "../times";
import { type Config, drop, samePath, useDraft, useEdit, useRights } from "../api";
import { CollectionPage, Handle, Words } from "../collection";
import type { Item } from "../form";
import { Making } from "../making";
import { openAt, PolicyDialog } from "../policy";
import { offRow, setOff, Turn } from "../turn";
import { Button, Cell, IconButton, Notice, Panel, Table } from "../ui";
import { descriptionField, nameColumn, nameField } from "./collections";
import { PolicyCells } from "./policies";

type Policy = Config["policies"][number];
type RuleSet = NonNullable<Config["ruleSets"]>[number];

/** What uses a time range. */
const users = (c: Config, name: string) => {
  const of = (l: { name: string; during?: string[] }[] | undefined, what = "") => (l ?? []).filter((x) => x.during?.includes(name)).map((x) => what + x.name);
  return [
    ...of([...c.policies, ...(c.ruleSets ?? []).flatMap((s) => s.policies)]),
    ...(c.updates?.checkDuring?.includes(name) || c.updates?.installDuring?.includes(name) ? ["updates"] : []),
    ...of(c.schedules, "schedule "),
    ...of((c.internetLines ?? []).map((l) => ({ name: l.interface, during: l.during })), "speed test "),
    ...(c.reporting?.during?.includes(name) ? ["report"] : []),
    ...of(c.notificationRules, "notification "),
    ...of(c.alerts, "channel "),
  ];
};

export const TimeRanges = () => (
  <CollectionPage
    name="timeRanges"
    noun="time range"
    title="Time ranges"
    about="Time windows, such as school days, every third Friday night, or chosen dates. Policies, updates, schedules, speed tests, reports and notifications can use them."
    empty="No time ranges yet."
    fresh={() => ({ name: "", periods: [{ name: "times", days: [], start: "", end: "" }] })}
    columns={[
      nameColumn,
      {
        head: "Holds",
        cell: (i) => (
          <ul>
            {((i.periods as Period[] | undefined) ?? []).map((p) => (
              <li key={p.name}>
                {big(words(p))}, {hours(p)}
              </li>
            ))}
          </ul>
        ),
      },
      {
        head: "Next",
        cell: (i, c) => {
          const n = ahead((i.periods as Period[] | undefined) ?? [], c.system?.timezone, 1)[0];
          return n ? date(n.day) : "never again";
        },
      },
      { head: "Used by", cell: (i, c) => <Words of={users(c, String(i.name))} any="nothing" /> },
    ]}
    fields={[
      nameField,
      descriptionField,
      {
        key: "periods",
        label: "Times",
        type: "own",
        edit: (v, onChange, c) => <Times value={(v as Period[] | undefined) ?? []} onChange={onChange} zone={c.system?.timezone} />,
        help: "A time until that is before the time from is on the next day. The range holds in each of these",
      },
    ]}
  />
);

/** Where a rule set is applied. */
const places = (c: Config, set: string) => c.policies.filter((p) => p.action === "apply" && p.ruleSet === set);
const zone = (z: string) => (z === "firewall" ? "this firewall" : z || "any");

export function RuleSets() {
  const draft = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const making = useContext(Making);
  const [chosen, setOpen] = useState<{ set: string; item: Item; isNew: boolean } | null>(null);
  const [said, setSaid] = useState("");
  const [query, setQuery] = useSearchParams();
  const wanted = query.get("open");
  const loaded = !!draft.data;
  // Here a link opens the policies of the set, and not the dialog with its name.
  useEffect(() => {
    if (making || !loaded || !wanted?.startsWith("ruleSets:")) return;
    document.getElementById(`set-${wanted.slice(9)}`)?.scrollIntoView({ block: "center" });
    setQuery((q) => (q.delete("open"), q), { replace: true });
  }, [wanted, loaded]);
  const config = draft.data?.config;
  const problems = draft.data?.problems ?? [];
  const change = (set: string, f: (s: RuleSet) => void) =>
    edit.mutateAsync((c) => {
      const s = c.ruleSets?.find((x) => x.name === set);
      if (s) f(s);
    });
  const quietly = (set: string, f: (s: RuleSet) => void) => void change(set, f).catch(() => {}); // the page shows why
  // Another dialog asks for the one of a policy in a set.
  const [set, part, name] = making?.kind === "ruleSets" && making.at?.[1] === "policies" ? making.at : [];
  const visited = config?.ruleSets?.find((s) => s.name === set)?.policies.find((p) => p.name === name);
  const gone = !!part && loaded && !visited;
  useEffect(() => {
    if (gone) making?.onDone();
  }, [gone]);
  const open = visited ? { set: set!, item: visited as unknown as Item, isNew: false } : chosen;
  const close = () => (part ? making?.onDone() : setOpen(null));
  const current = open && config?.ruleSets?.find((s) => s.name === open.set);
  const dialog = open && current && config && (
    <PolicyDialog
      title={open.isNew ? `Add policy to ${open.set}` : `Policy ${String(open.item.name)} in ${open.set}`}
      inSet
      initial={open.item}
      isNew={open.isNew}
      config={config}
      problems={problems}
      path={open.isNew ? [] : ["ruleSets", open.set, "policies", String(open.item.name)]}
      taken={current.policies.filter((p) => (p as unknown as Item) !== open.item).map((p) => p.name)}
      onClose={close}
      onDelete={visited ? () => change(open.set, (s) => drop(s.policies, (p) => p.name === open.item.name)) : undefined}
      onSave={(item) =>
        change(open.set, (s) => {
          const i = open.isNew ? -1 : s.policies.findIndex((p) => p.name === open.item.name);
          if (!open.isNew && i < 0) throw new Error("This policy does not exist any more. Close this and add it again if you still need it.");
          if (i < 0) s.policies.push(item as unknown as Policy);
          else s.policies[i] = item as unknown as Policy;
        })
      }
      back={() => openAt("/rule-sets", "ruleSets", open.set)}
    >
      {places(config, open.set).length > 0 && (
        <p className="text-sm text-soft">
          This change counts wherever the set is applied:{" "}
          {places(config, open.set).map((p, i) => (
            <Fragment key={p.name}>
              {i > 0 && ", "}
              {zone(p.from)} → {zone(p.to)}
            </Fragment>
          ))}
        </p>
      )}
    </PolicyDialog>
  );
  if (part) return dialog && createPortal(dialog, document.body);
  return (
    <CollectionPage
      name="ruleSets"
      noun="rule set"
      title="Rule sets"
      about="Groups of policies that you write once and apply between as many zones as you like. The place that applies a set runs its policies and then goes on below. A change here counts in all those places."
      empty="No rule sets yet. Add one, such as for DNS and time that every network needs, and apply it in a policy."
      fresh={() => ({ name: "", policies: [] })}
      columns={[
        nameColumn,
        { head: "Policies", cell: (i) => String((i.policies as unknown[] | undefined)?.length ?? 0) },
        {
          head: "Applied in",
          cell: (i, c) => {
            const at = places(c, String(i.name));
            if (!at.length) return <span className="text-soft">nowhere yet</span>;
            return (
              <span className="flex flex-wrap gap-x-4">
                {at.map((p) => (
                  <Link key={p.name} className="text-link" to={openAt("/policies", "policies", p.name)}>
                    {zone(p.from)} → {zone(p.to)}
                  </Link>
                ))}
              </span>
            );
          },
        },
      ]}
      fields={[nameField, descriptionField]}
    >
      {!making && config && (
        <div className="mt-4 space-y-4">
          {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
          {(config.ruleSets ?? []).map((s) => (
            <section key={s.name} id={`set-${s.name}`} aria-label={s.name}>
              <div className="mb-2 flex flex-wrap items-center gap-3">
                <h2 className="mr-auto text-lg font-semibold">{s.name}</h2>
                {operate && (
                  <Button onClick={() => setOpen({ set: s.name, item: { name: "", from: "", to: "", action: "allow" }, isNew: true })}>
                    <Plus size={16} /> Add policy to {s.name}
                  </Button>
                )}
              </div>
              <Panel>
                <Table filtered head={["Name", "Source", "Destination", "Service or app", "Action", "Then", ""]} empty="No policies in this set yet.">
                  {s.policies.map((p, i) => (
                    <tr key={p.name} data-order={i} className={offRow(p.disabled)}>
                      <Cell>
                        <div className="flex items-start gap-1.5">
                          {operate && s.policies.length > 1 && (
                            <Handle
                              name={p.name}
                              at={i}
                              of={s.policies.map((_, n) => n)}
                              busy={edit.isPending}
                              onMove={(to) => {
                                setSaid(`${p.name} is now ${to + 1} of ${s.policies.length}`);
                                quietly(s.name, (x) => void x.policies.splice(to, 0, ...x.policies.splice(i, 1)));
                              }}
                            />
                          )}
                          <Turn name={p.name} off={!!p.disabled} path={["ruleSets", s.name, "policies", p.name]} disabled={!operate || edit.isPending} onTurn={(off) => quietly(s.name, (x) => x.policies.filter((y) => y.name === p.name).forEach((y) => setOff(y, off)))}>
                            <span className="font-medium">{p.name}</span>
                            {p.description && <p className="text-xs text-soft">{p.description}</p>}
                            {(p.from || p.to) && <p className="text-xs text-soft">only {zone(p.from)} → {zone(p.to)}</p>}
                            {problems
                              .filter((x) => samePath(x.path, ["ruleSets", s.name, "policies", p.name]))
                              .map((x) => (
                                <p key={x.message} className="mt-1 max-w-sm text-xs text-bad">
                                  {x.message}
                                </p>
                              ))}
                          </Turn>
                        </div>
                      </Cell>
                      <PolicyCells p={p} config={config} />
                      <Cell className="w-0 py-1">
                        <div className={operate ? "flex justify-end" : "hidden"}>
                          <IconButton label={`Edit ${p.name}`} onClick={() => setOpen({ set: s.name, item: p as unknown as Item, isNew: false })}>
                            <Pencil size={16} />
                          </IconButton>
                          <IconButton label={`Delete ${p.name}`} disabled={edit.isPending} onClick={() => quietly(s.name, (x) => void x.policies.splice(i, 1))}>
                            <Trash2 size={16} />
                          </IconButton>
                        </div>
                      </Cell>
                    </tr>
                  ))}
                </Table>
              </Panel>
            </section>
          ))}
          <p role="status" className="sr-only">
            {said}
          </p>
        </div>
      )}
      {dialog}
    </CollectionPage>
  );
}
