import { Info, Plus, TriangleAlert, Upload, X } from "lucide-react";
import { Lines, wholeLine } from "./lines";
import { createContext, type ReactNode, useContext, useEffect, useId, useRef, useState } from "react";
import { createPortal } from "react-dom";
import type { Config, Problem } from "./api";
import { samePath } from "./api";
import { AddressInput, InUse } from "./address";
import { type Make, Makers, Making, nouns, type Option, type Options } from "./making";
import { type About, Help, onF1, plain } from "./help";
import { offers, useNetworks, type Wants } from "./networks";
import { Picker, PortState, Select, Suggest } from "./picker";
import { propose } from "./propose";
import { scope } from "./scope";
import { weakness } from "./weak";
import { Button, Check, Choice, Dialog, IconButton, Notice } from "./ui";

export type Item = Record<string, unknown>;

/** Whether inputs belong to an entry of a list. Such entries are shared as a whole. */
const InEntry = createContext(false);

/** The part of the configuration that inputs are in, such as backups or telemetry.snmp. Inputs then warn about weak encryption. */
export const PartOf = createContext("");

/** The entry that holds the list of entries an input is in. */
const Around = createContext<Item>({});

/** A moment as the browser's input for dates wants it, in the time zone of the user. */
const localTime = (iso: unknown) => {
  const t = new Date(String(iso ?? ""));
  if (Number.isNaN(t.getTime())) return "";
  return new Date(t.getTime() - t.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
};

/** An end time that has passed. */
export const ended = (iso: unknown) => Boolean(iso) && !(new Date(String(iso)).getTime() > Date.now());

export const expiresField: Field = { key: "expires", label: "Ends", type: "time", help: "Refused after this time. Empty means no end" };

/** Describes one input of an editor. */
export type Field = {
  /** The property. In an Editor, "tunnel.remote" is a property of a property. */
  key: string;
  label: string;
  /** What its question mark says. It can have a link into the documentation, see help.tsx. */
  help?: About;
  type?: "text" | "password" | "number" | "check" | "choice" | "list" | "items" | "paragraphs" | "time" | "file" | "own";
  /** A choice whose values are numbers. */
  number?: boolean;
  placeholder?: string;
  /** Choices, or suggestions for a list that also takes typed values. */
  options?: Options;
  /** A list that only takes values from options. */
  only?: boolean;
  /** What an empty list means, such as "Any address". */
  any?: string;
  /** The choice can be left empty, shown with this label. */
  none?: string;
  /** It is an address or a network. The input then knows the networks here and the address plan. */
  net?: Wants;
  show?: (item: Item) => boolean;
  /** In an entry of type items: what is different for this entry, such as the label. */
  as?: (item: Item) => Partial<Field>;
  /** In an Editor: the column it stands in. Columns are next to each other. */
  at?: string;
  /** In an Editor: what the input starts with when the property has no value yet. */
  start?: (item: Item) => unknown;
  /** In an Editor, a Section or an entry of type items: what else changes with a new value. */
  then?: (value: unknown, item: Item, around: Item) => Item;
  /** In an Editor: this list shows only these values of the property. Another field with the same key has the rest. */
  part?: (value: string, config: Config) => boolean;
  /** In an Editor: what stands below the input. set changes its value. */
  below?: (item: Item, set: (v: unknown) => void) => ReactNode;
  /** In an Editor: the tab it is on. Fields without one are on the first tab. */
  tab?: string;
  /** What a new entry made from this menu starts with. */
  with?: (item: Item) => Item;
  /** In an Editor: rarely needed, so it is below "More settings". */
  more?: boolean;
  /** In an Editor: where the setting is in the entry, if key does not say so. */
  path?: string[];
  /** An input of its own, for type own. It gets the whole width. */
  edit?: (value: unknown, onChange: (v: unknown) => void, config: Config, item: Item) => ReactNode;
  /** Inputs of each entry, for type items. */
  fields?: Field[];
  /** A new entry, for type items. */
  fresh?: Item;
  /** For type items whose entries hold lists themselves: the other inputs of an entry share one line. */
  dense?: boolean;
  /** For type items: the list in propose.ts that says how a new entry is named, such as "serverPools.servers". */
  of?: string;
};

export const choices = (...values: string[]) => () => values.map((value) => ({ value }));

const additions = (makes: Make[], onMake: (m: Make) => void) => makes.map((m) => ({ label: `New ${nouns[m.kind]}…`, onPick: () => onMake(m) }));

/** The dialog of another page on top of this one, to add what a menu lacks. */
export function NewEntry({ make, onDone }: { make: Make; onDone: (name?: string) => void }) {
  const page = useContext(Makers)(make.kind);
  return createPortal(
    // Events pass from here to the form around it, which must not take them for its own.
    <div hidden onSubmit={(e) => e.stopPropagation()}>
      <Making value={{ ...make, onDone }}>{page}</Making>
    </div>,
    document.body,
  );
}

function List({ field, value, onChange, options, id, invalid, disabled, makes, onMake }: { disabled: boolean; makes: Make[]; onMake: (m: Make) => void; field: Field; value: string[]; onChange: (v: string[]) => void; options: Option[]; id: string; invalid: boolean }) {
  const [text, setText] = useState("");
  const left = options.filter((o) => !value.includes(o.value));
  const take = (raw: string) => {
    const words = raw.split(/[\s,]+/).filter((w) => w && !value.includes(w));
    if (words.length) onChange([...value, ...words]);
    setText("");
  };
  return (
    // What is chosen stands in the same box as the input, so that the box lines up with its neighbors.
    <div data-box={value.length > 0 || undefined} data-invalid={invalid || undefined} className={value.length ? "field-several" : undefined}>
      {value.length > 0 && (
        <ul className="contents">
          {value.map((v) => (
            <li key={v} className="my-1.5 flex min-w-0 items-center rounded-sm bg-hover pl-2 font-mono text-sm">
              <span className="min-w-0 break-all">{v}</span>
              <PortState of={options.find((o) => o.value === v)} brief />
              <button type="button" aria-label={`Remove ${v}`} className="shrink-0 rounded-sm p-1 text-soft hover:text-bad" onClick={() => onChange(value.filter((x) => x !== v))}>
                <X size={14} />
              </button>
            </li>
          ))}
        </ul>
      )}
      {field.only ? (
        <Picker id={id} invalid={invalid} disabled={disabled || options.length + makes.length === 0} several value={value} options={options} text={value.length === 0 && field.any ? field.any : options.length + makes.length ? "Add…" : "There is nothing to choose yet"} onPick={(v) => onChange(value.includes(v) ? value.filter((x) => x !== v) : [...value, v])} more={additions(makes, onMake)} />
      ) : (
        <Suggest
          id={id}
          aria-invalid={invalid}
          className="field"
          options={left}
          value={text}
          disabled={disabled}
          placeholder={value.length ? "Add…" : (field.placeholder ?? "Type and press Enter")}
          onText={setText}
          onPick={(v) => {
            onChange([...value, v]);
            setText("");
          }}
          onBlur={() => take(text)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && text) {
              e.preventDefault();
              take(text);
            }
          }}
        />
      )}
    </div>
  );
}

/** Warns about addresses that were added to a list and that a device has already. */
function NewOnes({ value, iface }: { value: string[]; iface?: string }) {
  const first = useRef(value);
  return value.filter((v) => !first.current.includes(v)).map((v) => <InUse key={v} address={v.split("/")[0]} iface={iface} />);
}

function Items({ field, value, onChange, config }: { field: Field; value: Item[]; onChange: (v: Item[]) => void; config: Config }) {
  const around = useContext(Around);
  const many = (field.fields?.length ?? 0) > 3; // needs two lines for each entry
  const nested = field.fields?.some((f) => f.type === "items"); // a small form for each entry
  const grid = nested && field.dense
    ? "grid min-w-0 flex-1 grid-cols-[repeat(auto-fit,minmax(9rem,1fr))] items-end gap-x-2 gap-y-2"
    : nested
    ? "grid min-w-0 flex-1 items-start gap-x-4 gap-y-3.5 md:grid-cols-2 lg:grid-cols-3"
    : many
      ? "grid min-w-0 flex-1 grid-cols-[repeat(auto-fit,minmax(7.5rem,1fr))] gap-x-2"
      : "flex min-w-0 flex-1 flex-wrap items-end gap-2";
  const fields = field.fields ?? [];
  /** The name that fits an entry. Without a list in of, entries have none of their own. */
  const suggest = (e: Item, all: Item[]) => (field.of ? propose(field.of, { ...flatten(e, fields), name: undefined }, config, all.filter((x) => x !== e).map((x) => String(x.name ?? ""))) : "");
  // A new entry keeps the suggestion until somebody types a name. One that was saved has an id, and keeps its name.
  const follows = (e: Item) => Boolean(field.of) && !e.uuid && (!e.name || e.name === suggest(e, value));
  const change = (i: number, f: Field, v: unknown) => {
    const e = value[i]!;
    const free = f.key !== "name" && follows(e);
    const before = free ? { ...e, name: "" } : e;
    const after = unflatten({ ...flatten(before, fields), [f.key]: v, ...f.then?.(v, before, around) }, fields);
    const all = value.map((x, j) => (j === i ? after : x));
    onChange(free && !after.name ? all.map((x) => (x === after ? { ...after, name: suggest(after, all) } : x)) : all);
  };
  const add = () => {
    const e = field.fresh ?? Object.fromEntries(fields.map((f) => [f.key, f.type === "list" || f.type === "items" ? [] : f.type === "check" ? undefined : ""]));
    onChange([...value, field.of ? { ...e, name: suggest(e, value) } : e]);
  };
  return (
    <div className={many ? "space-y-4" : "space-y-2"}>
      {value.map((entry, i) => (
        <div key={i} className={`flex gap-2 ${many ? "items-start" : "items-end"} ${nested ? "rounded-md border border-line p-3" : ""}`}>
          <div className={grid}>
            {field.fields?.filter((f) => f.show?.(flatten(entry, field.fields ?? [])) ?? true).map((f) => ({ ...f, ...f.as?.(flatten(entry, field.fields ?? [])) })).map((f) => (
              // The inputs of a line stand next to each other, however long the labels above and the words below are.
              <div
                key={f.key}
                // An emptied name gets the suggestion back.
                onBlur={f.key === "name" && !entry.name && follows(entry) ? () => onChange(value.map((e) => (e === entry ? { ...e, name: suggest(e, value) } : e))) : undefined}
                className={nested ? (f.type === "items" ? "col-span-full min-w-0" : "min-w-0") : !many ? "min-w-24 flex-1" : f.type === "check" ? "row-span-2 min-w-0 self-center" : "row-span-2 grid min-w-0 grid-rows-subgrid pb-2 last:pb-0 [&>div]:contents"}
              >
                <Input field={f} item={flatten(entry, field.fields ?? [])} config={config} onChange={(v) => change(i, f, v)} />
              </div>
            ))}
          </div>
          <IconButton label="Remove" className={`shrink-0 ${many ? "mt-7" : "mb-1"}`} onClick={() => onChange(value.filter((_, j) => j !== i))}>
            <X size={16} />
          </IconButton>
        </div>
      ))}
      <Button onClick={add}>Add</Button>
    </div>
  );
}

/**
 * Names that a shared configuration may not know, because they exist only on the
 * firewalls: zones, interfaces, users and objects. They can be typed. Options
 * that do not look at the configuration are a fixed set.
 */
const typed = (f: Field): Field => (scope.kind === "shared" && f.options?.length ? { ...f, only: false, type: f.type === "choice" ? undefined : f.type, placeholder: f.placeholder ?? f.none } : f);

export function Input({ field: given, item, config, onChange, problems = [], disabled = false }: { field: Field; item: Item; config: Config; onChange: (v: unknown) => void; problems?: string[]; disabled?: boolean }) {
  const field = typed(given);
  const id = useId();
  const entry = useContext(InEntry);
  const maker = useContext(Makers);
  const [making, setMaking] = useState<Make | null>(null);
  const makes = !disabled ? (given.options?.makes ?? []).filter((m) => maker(m.kind)) : [];
  const value = item[field.key];
  const { net } = given;
  const around = useContext(Around);
  const known = useNetworks(net !== undefined);
  const networks = net ? known.networks.filter((n) => (!net.only || n.range.six === (net.only === "ipv6")) && (net.from?.(n, item, around) ?? true)) : [];
  const named = field.options?.(config, item, around) ?? [];
  const options = net ? offers(net, networks, known.unused, named, config) : named;
  const invalid = problems.length > 0;
  const part = useContext(PartOf);
  const weak = part ? weakness(`${part}.${field.key}`, value, item, config) : undefined;
  const common = { id, disabled, "aria-invalid": invalid, "aria-describedby": `${id}-help`, className: "field" };
  const help = (
    <div id={`${id}-help`}>
      {problems.map((p) => (
        <p key={p} className="mt-1.5 text-sm text-bad">
          {p}
        </p>
      ))}
      {weak && (
        <p className="mt-1.5 flex gap-1.5 text-xs text-ink-2">
          {weak.note ? <Info size={14} aria-hidden className="mt-px shrink-0 text-soft" /> : <TriangleAlert size={14} aria-hidden className="mt-px shrink-0 text-warn" />}
          <span className="min-w-0">{weak.text}</span>
        </p>
      )}
      {field.help && <span className="sr-only">{plain(field.help)}</span>}
    </div>
  );
  const mark = field.help && <Help form title={field.label} about={field.help} />;
  // A shared setting can also be left to each firewall, which is not the same as off.
  if (field.type === "check" && scope.kind === "shared" && !entry) {
    return (
      <div onKeyDown={onF1}>
        <div className="mb-1.5 flex items-center gap-1.5">
          <label htmlFor={id} className="text-sm font-medium text-ink-2">
            {field.label}
          </label>
          {mark}
        </div>
        <Picker
          id={id}
          disabled={disabled}
          invalid={invalid}
          help={`${id}-help`}
          value={[typeof value === "boolean" ? String(value) : ""]}
          options={[{ value: "" }, { value: "true", label: "On" }, { value: "false", label: "Off" }].map((o) => ({ label: "As each firewall has it", ...o }))}
          text={value === true ? "On" : value === false ? "Off" : "As each firewall has it"}
          onPick={(v) => onChange(v === "" ? undefined : v === "true")}
        />
        {help}
      </div>
    );
  }
  if (field.type === "check") {
    return (
      <div onKeyDown={onF1}>
        <div className="flex items-center gap-1.5">
          <Check checked={value === true} disabled={disabled} aria-describedby={`${id}-help`} onChange={(e) => onChange(e.target.checked || undefined)}>
            {field.label}
          </Check>
          {mark}
        </div>
        {help}
      </div>
    );
  }
  let input;
  switch (field.type) {
    case "choice": {
      const choose = (v: string) => onChange(field.number && v ? Number(v) : v || (field.none ? undefined : ""));
      const chosen = value === undefined || value === null ? "" : String(value);
      const empty = field.none ? (scope.kind === "shared" && !entry ? `As each firewall has it. Without a choice there: ${field.none}` : field.none) : "Choose…";
      const all = field.none ? [{ value: "", label: empty }, ...options] : options;
      input = <Picker id={id} invalid={invalid} disabled={disabled} help={`${id}-help`} value={[chosen]} options={all} text={options.find((o) => o.value === chosen)?.label ?? (chosen || empty)} onPick={choose} more={additions(makes, setMaking)} />;
      break;
    }
    case "list":
      input = <List field={field} id={id} invalid={invalid} disabled={disabled} makes={makes} onMake={setMaking} value={(value as string[]) ?? []} onChange={onChange} options={options} />;
      // Of an interface, its own network is asked, which the firewall may not know yet.
      if (net && (net.free || net.take === "new")) input = <>{input}<NewOnes value={(value as string[]) ?? []} iface={net.take === "new" ? (item.name as string) : undefined} /></>;
      break;
    case "items":
      input = (
        <InEntry value={true}>
          <PartOf value={part && `${part}.${field.key}`}>
            <Around value={item}>
              <Items field={field} value={(value as Item[]) ?? []} onChange={onChange} config={config} />
            </Around>
          </PartOf>
        </InEntry>
      );
      break;
    case "own":
      input = field.edit?.(value, onChange, config, item);
      break;
    case "paragraphs":
      // Each line is an entry. Empty ones stay while typing, and Section drops them.
      input = <textarea {...common} rows={6} value={((value as string[]) ?? []).join("\n")} placeholder={field.placeholder} onChange={(e) => onChange(e.target.value === "" ? undefined : e.target.value.split("\n"))} />;
      break;
    case "file":
      // Text that comes in a file, such as a key. It can be pasted too.
      input = (
        <>
          <textarea {...common} rows={3} spellCheck={false} className="field font-mono text-xs" value={(value as string) ?? ""} placeholder={field.placeholder} onChange={(e) => onChange(e.target.value)} />
          <label className="az-btn az-btn--secondary mt-2 cursor-pointer focus-within:outline-2">
            <Upload size={16} aria-hidden /> Choose a file
            <input
              type="file"
              aria-label={`File for: ${field.label}`}
              disabled={disabled}
              className="sr-only"
              onChange={(e) => {
                const f = e.target.files?.[0];
                e.target.value = ""; // the same file can be chosen again
                void f?.text().then(onChange);
              }}
            />
          </label>
        </>
      );
      break;
    case "time":
      input = (
        <input
          {...common}
          type="datetime-local"
          value={localTime(value)}
          onChange={(e) => onChange(e.target.value ? `${new Date(e.target.value).toISOString().slice(0, 19)}Z` : undefined)}
        />
      );
      break;
    default: {
      const number = field.type === "number";
      const change = (v: string) => onChange(v || (given.type === "choice" && given.none ? undefined : ""));
      if (net && (net.take ?? "address") === "address" && !field.type) {
        const bound = net.from !== undefined;
        // Without a network it must be in, there is little point in one that only the plan has.
        const near = bound ? networks : networks.filter((n) => n.interface);
        input = <AddressInput {...common} wants={net} networks={near} bound={bound} options={options} value={(value as string) ?? ""} onChange={change} config={config} placeholder={field.placeholder} name={(item.name as string | undefined) || undefined} mac={item.mac as string | undefined} />;
        break;
      }
      if (options.length && !field.type) {
        input = <Suggest {...common} options={options} value={(value as string) ?? ""} placeholder={field.placeholder} onText={change} />;
        break;
      }
      input = (
        <input
          {...common}
          type={field.type ?? "text"}
          autoComplete={field.type === "password" ? "new-password" : "off"}
          value={(value as string | number) ?? ""}
          placeholder={field.placeholder}
          onChange={(e) => onChange(number ? (e.target.value === "" ? undefined : Number(e.target.value)) : e.target.value || (given.type === "choice" && given.none ? undefined : ""))}
        />
      );
    }
  }
  // A menu offers this itself.
  const beside = field.type === "choice" || field.only ? [] : makes;
  // A list without entries is one line.
  const bare = field.type === "items" && !((value as Item[] | undefined)?.length);
  return (
    <div onKeyDown={onF1} className={bare ? "flex flex-wrap items-center gap-x-4 [&>div]:m-0 [&>div:last-child]:contents" : undefined}>
      <div className="mb-1.5 flex min-w-0 items-end justify-between gap-2">
        <span className="flex min-w-0 items-center gap-1.5">
          <label htmlFor={id} className="min-w-0 text-sm font-medium text-ink-2">
            {field.label}
          </label>
          {mark}
        </span>
        {beside.length > 1 && (
          <Select
            value=""
            label={`New entry for: ${field.label}`}
            title="New"
            className="flex shrink-0 items-center gap-1 text-xs text-link hover:underline"
            trigger={<><Plus size={13} aria-hidden /> New</>}
            options={beside.map((m) => ({ value: m.kind, label: `New ${nouns[m.kind]}…` }))}
            onChange={(kind) => setMaking(beside.find((m) => m.kind === kind)!)}
          />
        )}
        {beside.length === 1 && beside.map((m) => (
          <button key={m.kind} type="button" title={`New ${nouns[m.kind]}`} aria-label={`New ${nouns[m.kind]} for: ${field.label}`} className="flex shrink-0 items-center gap-1 text-xs text-link hover:underline" onClick={() => setMaking(m)}>
            <Plus size={13} aria-hidden /> New
          </button>
        ))}
      </div>
      <div className="min-w-0">
        {input}
        {making && (
          <NewEntry
            make={{ ...making, with: making.kind === "allocations" ? (net?.from && networks[0]?.subnet ? { subnet: networks[0].subnet } : undefined) : field.with ? { ...making.with, ...field.with(item) } : making.with }}
            onDone={(name) => {
              setMaking(null);
              if (name) onChange(field.type === "list" ? [...((value as string[]) ?? []).filter((v) => v !== name), name] : name);
            }}
          />
        )}
        {help}
      </div>
    </div>
  );
}

const nested = (fields: Field[]) => fields.filter((f) => f.key.includes("."));

export function flatten(item: Item, fields: Field[]): Item {
  const out = { ...item };
  for (const f of nested(fields)) {
    const [outer, inner] = f.key.split(".") as [string, string];
    const v = (item[outer] as Item | undefined)?.[inner];
    if (v !== undefined) out[f.key] = v;
  }
  return out;
}

export function unflatten(item: Item, fields: Field[]): Item {
  const out = { ...item };
  for (const f of nested(fields)) {
    const [outer, inner] = f.key.split(".") as [string, string];
    const { [inner]: _, ...rest } = (out[outer] as Item | undefined) ?? {};
    out[outer] = f.key in item ? { ...rest, [inner]: item[f.key] } : rest;
    delete out[f.key];
  }
  for (const f of nested(fields)) {
    const [outer] = f.key.split(".") as [string];
    if (out[outer] && Object.keys(out[outer] as Item).length === 0) delete out[outer];
  }
  return out;
}

/** Whether an input has a value. */
const given = (v: unknown) => (Array.isArray(v) ? v.length > 0 : v !== undefined && v !== "" && v !== false);

export const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

const nameHelp = "Until you type a name, the firewall suggests one that follows the settings of the entry.";

const named = (help?: About): About => (help ? { ...(typeof help === "string" ? undefined : help), text: `${typeof help === "string" ? help : help.text}\n\n${nameHelp}` } : nameHelp);

/**
 * The name of a new entry. Until somebody types one, it says what the entry does, see
 * propose.ts. An entry without a name in item is one that still has the suggestion.
 */
export function useNaming({ of, key = "name", config, taken, options }: {
  /** The list it is for, or nothing for an entry that has its name already. */
  of?: string;
  key?: string;
  config: Config;
  taken?: string[];
  /** Names that the system gives. Then it is one of these. */
  options?: Options;
}) {
  // While somebody empties the input to type another name, the suggestion must not come back into it.
  const [emptied, setEmptied] = useState(false);
  const entered = useRef(false);
  const suggest = (item: Item): string => {
    if (!of) return "";
    const found = options?.(config, item, {}) ?? [];
    return found.length ? (found.find((o) => !taken?.includes(o.value))?.value ?? "") : propose(of, item, config, taken);
  };
  const typed = (item: Item) => String(item[key] ?? "").trim();
  return {
    /** What to save. */
    name: (item: Item) => typed(item) || suggest(item),
    /** The input for the name. input makes it from a field and the entry. */
    wrap: (field: Field, item: Item, input: (f: Field, item: Item) => ReactNode) => {
      if (!of) return input(field, item);
      const suggestion = typed(item) ? "" : suggest(item);
      return (
        <div
          key={field.key}
          className="min-w-0"
          onFocus={(e) => {
            entered.current = true;
            if (suggestion && e.target instanceof HTMLInputElement) e.target.select();
          }}
          onClick={(e) => {
            // The first click takes all of a suggestion, to type over it. The next one places the cursor.
            if (entered.current && suggestion && e.target instanceof HTMLInputElement) e.target.select();
            entered.current = false;
          }}
          onChange={(e) => setEmptied((e.target as unknown as HTMLInputElement).value === "")}
          onBlur={() => setEmptied(false)}
        >
          {input({ ...field, placeholder: suggestion || field.placeholder, help: named(field.help) }, emptied || !suggestion ? item : { ...item, [key]: suggestion })}
        </div>
      );
    },
  };
}

/** Edits one entry in a dialog. onSave returns a promise that rejects when the draft was not stored. */
export function Editor({ title, action = "Save to draft", fields, initial, stored, config, problems = [], path = [], keyField, of, taken, onSave, onDelete, onClose, children, tools }: {
  title: string;
  /** The main button. */
  action?: string;
  fields: Field[];
  initial: Item;
  /** The entry as it is in the draft now. What changes there while the dialog is open also changes here, except in inputs that were used. */
  stored?: Item;
  config: Config;
  problems?: Problem[];
  path?: string[];
  keyField?: string;
  /** The list that the entry is in, such as "sdwan.lines". A new entry then gets a name that fits it. Every Editor with a name needs it. */
  of?: string;
  taken?: string[];
  onSave: (item: Item) => Promise<unknown>;
  /** Shows a button that deletes the entry. When it returns a promise that rejects, the dialog says why. */
  onDelete?: () => unknown;
  onClose: () => void;
  children?: ReactNode;
  /** What can be done with the entry as it is now, such as a test. */
  tools?: (item: Item) => ReactNode;
}) {
  const [item, setItem] = useState(() => {
    const flat = flatten(initial, fields);
    for (const f of fields) if (f.start && flat[f.key] === undefined) flat[f.key] = f.start(flat);
    return flat;
  });
  // What the inputs hold now, also before the next render.
  const latest = useRef(item);
  // What somebody changed here stays, whatever the draft says.
  const touched = useRef(new Set<string>());
  const before = useRef(flatten(stored ?? initial, fields));
  useEffect(() => {
    if (!stored) return;
    const [was, now] = [before.current, flatten(stored, fields)];
    before.current = now;
    const changed = [...new Set([...Object.keys(was), ...Object.keys(now)])].filter((k) => !touched.current.has(k) && !same(was[k], now[k]) && same(latest.current[k], was[k]));
    if (!changed.length) return;
    latest.current = { ...latest.current, ...Object.fromEntries(changed.map((k) => [k, now[k]])) };
    setItem(latest.current);
  }, [JSON.stringify(stored)]);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const [tab, setTab] = useState("General");
  const shown = fields.filter((f) => f.show?.(item) ?? true);
  /** Without what the chosen type does not use. */
  const keep = (item: Item): Item => Object.fromEntries(Object.entries(item).filter(([k, v]) => v !== undefined && (shown.some((f) => f.key === k) || !fields.some((f) => f.key === k))));
  const keyed = keyField ? fields.find((f) => f.key === keyField) : undefined;
  // The destination of a route is an address and not a name, so nothing can be suggested for it.
  const addressed = keyed?.options?.makes?.some((m) => m.kind === "addresses");
  const naming = useNaming({ of: keyed && !addressed && !initial[keyed.key] ? of : undefined, key: keyField, config, taken, options: keyed?.options });
  const save = async () => {
    // A list takes the typed value when it loses the focus.
    (document.activeElement as HTMLElement | null)?.blur();
    const item = latest.current;
    const kept = keep(item);
    const key = keyField ? naming.name(kept) : "";
    if (keyField && !key) return setError(`Enter: ${fields.find((f) => f.key === keyField)?.label.toLowerCase()}`);
    if (taken?.includes(key)) return setError(`${key} already exists`);
    // The same for the values of a list that has several inputs.
    // A shown input without a part has all of them.
    for (const f of fields.filter((f) => f.part && !shown.includes(f) && !shown.some((x) => x.key === f.key && !x.part) && kept[f.key])) kept[f.key] = (kept[f.key] as string[]).filter((v) => !f.part!(v, config));
    for (const f of shown) if (f.part && !given(kept[f.key])) delete kept[f.key];
    if (keyField) kept[keyField] = key;
    for (const f of shown) if (kept[f.key] === "" && (initial[f.key] === undefined || f.key.includes("."))) delete kept[f.key];
    setSaving(true);
    try {
      await onSave(unflatten(kept, fields));
      onClose();
    } catch (e) {
      setError((e as Error).message);
      setSaving(false);
    }
  };
  const erase = async () => {
    setSaving(true);
    try {
      await onDelete?.();
    } catch (e) {
      setError((e as Error).message);
    }
    setSaving(false);
  };
  const [expanded, setExpanded] = useState(() => fields.some((f) => f.more && given(item[f.key])));
  const valuesOf = (f: Field) => ((item[f.key] as string[] | undefined) ?? []).filter((v) => !f.part || f.part(v, config));
  /** Whether a problem is about this input, when several have the same property. */
  const about = (f: Field, message: string) => {
    if (!f.part) return true;
    const others = shown.filter((o) => o !== f && o.key === f.key);
    const names = (o: Field) => message.includes(o.at ?? o.label) || valuesOf(o).some((v) => message.includes(v));
    return names(f) || !others.some(names);
  };
  const problemsOf = (f: Field) => (path.length ? problems.filter((p) => samePath(p.path, [...path, ...(f.path ?? f.key.split("."))]) && about(f, p.message)).map((p) => p.message) : []);
  // They are about the draft, so not about a value that is not saved yet.
  const changed = (f: Field) => touched.current.has(f.key) && !same(item[f.key], before.current[f.key]);
  const input = (f: Field) => (f === keyed ? naming.wrap(f, keep(item), entry) : entry(f, item));
  const entry = (f: Field, item: Item) => (
    <div key={`${f.key} ${f.label}`} data-field={f.key} className={wholeLine(f) ? "col-span-full" : "min-w-0"}>
      <Input
        field={f}
        item={f.part ? { ...item, [f.key]: valuesOf(f) } : item}
        config={config}
        onChange={(v) => change(f, v)}
        problems={changed(f) ? [] : problemsOf(f)}
      />
      {f.below?.(item, (v) => change(f, v))}
    </div>
  );
  const change = (f: Field, v: unknown) => {
          const rest = f.part ? ((latest.current[f.key] as string[] | undefined) ?? []).filter((x) => !f.part!(x, config)) : [];
          const more = f.then?.(v, latest.current, {}) ?? {};
          for (const k of [f.key, ...Object.keys(more)]) touched.current.add(k);
          latest.current = { ...latest.current, [f.key]: f.part ? [...rest, ...(v as string[])] : v, ...more };
          setItem(latest.current);
  };
  const general = "General";
  const tabs = [...new Set(shown.map((f) => f.tab ?? general))];
  // A choice on one tab can take another tab away.
  const now = tabs.includes(tab) ? tab : general;
  const visible = shown.filter((f) => (f.tab ?? general) === now);
  const wrong = (t: string) => shown.some((f) => (f.tab ?? general) === t && !changed(f) && problemsOf(f).length > 0);
  const usual = visible.filter((f) => !f.more);
  const more = visible.filter((f) => f.more);
  const first = usual.findIndex((f) => f.at);
  const columns = [...new Set(usual.flatMap((f) => f.at ?? []))];
  const wide = fields.length > 4 || fields.some((f) => f.type === "own");
  const grid = wide ? "grid gap-x-4 gap-y-3.5 md:grid-cols-2 lg:grid-cols-3" : "space-y-4";
  return (
    <Dialog title={title} onClose={onClose} wide={wide}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          e.stopPropagation(); // it can be on top of another one
          void save();
        }}
      >
        <InEntry value={Boolean(keyField)}>
          <PartOf value={of ?? (keyField ? path.slice(0, -1) : path).join(".")}>
          <div className="space-y-4">
            {error && <Notice tone="bad">{error}</Notice>}
            {tabs.length > 1 && <Choice label="Settings" value={now} options={tabs.map((t) => ({ value: t, label: wrong(t) ? `${t} (!)` : t }))} onChange={setTab} />}
            <Lines grid={grid} fields={first < 0 ? usual : usual.slice(0, first)}>{input}</Lines>
            {columns.length > 0 && (
              <div className={`${grid} border-y border-line py-3.5`}>
                {columns.map((c) => (
                  <fieldset key={c} className="min-w-0 space-y-3.5">
                    <legend className="sr-only">{c}</legend>
                    {usual.filter((f) => f.at === c).map(input)}
                  </fieldset>
                ))}
              </div>
            )}
            {first >= 0 && <Lines grid={grid} fields={usual.slice(first).filter((f) => !f.at)}>{input}</Lines>}
            {more.length > 0 && (
              <details open={expanded || more.some((f) => problemsOf(f).length)} onToggle={(e) => setExpanded(e.currentTarget.open)}>
                <summary className="cursor-pointer text-sm">
                  <span className="font-medium">More settings</span>
                  {!expanded && <span className="text-soft">: {more.map((f) => f.label.toLowerCase()).join(", ")}</span>}
                </summary>
                <div className="mt-4"><Lines grid={grid} fields={more}>{input}</Lines></div>
              </details>
            )}
          </div>
          </PartOf>
        </InEntry>
        {children && <div className="mt-4">{children}</div>}
        {tools && <div className="mt-4">{tools({ ...keep(item), ...(keyField && !item[keyField] ? { [keyField]: naming.name(keep(item)) } : {}) })}</div>}
        <div className="sticky bottom-0 z-10 -mx-6 mt-4 -mb-6 flex justify-end gap-2 border-t border-line bg-raised px-6 py-3">
          {onDelete && (
            <Button look="danger" className="mr-auto" disabled={saving} onClick={() => void erase()}>
              Delete
            </Button>
          )}
          <Button onClick={onClose}>Cancel</Button>
          {/* Keeps the focus where it is, or the button could move away under the pointer before the click. */}
          <Button look="main" type="submit" disabled={saving} onMouseDown={(e) => e.preventDefault()}>
            {action}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
