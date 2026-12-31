import { X } from "lucide-react";
import { createContext, type ReactNode, useContext, useId, useRef, useState } from "react";
import type { Config, Problem } from "./api";
import { samePath } from "./api";
import { scope } from "./scope";
import { Button, Check, Dialog, IconButton, Notice } from "./ui";

export type Item = Record<string, unknown>;

/** Whether inputs belong to an entry of a list. Such entries are shared as a whole. */
const InEntry = createContext(false);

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
  help?: string;
  type?: "text" | "password" | "number" | "check" | "choice" | "list" | "items" | "paragraphs" | "time";
  placeholder?: string;
  /** Choices, or suggestions for a list that also takes typed values. */
  options?: (config: Config, item: Item) => { value: string; label?: string }[];
  /** A list that only takes values from options. */
  only?: boolean;
  /** The choice can be left empty, shown with this label. */
  none?: string;
  show?: (item: Item) => boolean;
  /** Inputs of each entry, for type items. */
  fields?: Field[];
  /** A new entry, for type items. */
  fresh?: Item;
};

export const choices = (...values: string[]) => () => values.map((value) => ({ value }));

function List({ field, value, onChange, options, id, invalid }: { field: Field; value: string[]; onChange: (v: string[]) => void; options: { value: string; label?: string }[]; id: string; invalid: boolean }) {
  const [text, setText] = useState("");
  const left = options.filter((o) => !value.includes(o.value));
  const add = (raw: string) => {
    const words = raw.split(/[\s,]+/).filter((w) => w && !value.includes(w));
    if (words.length) onChange([...value, ...words]);
    setText("");
  };
  return (
    <div>
      {value.length > 0 && (
        <ul className="mb-2 flex flex-wrap gap-1.5">
          {value.map((v) => (
            <li key={v} className="flex items-center rounded-sm bg-hover pl-2 font-mono text-sm">
              {v}
              <button type="button" aria-label={`Remove ${v}`} className="rounded-sm p-1.5 text-soft hover:text-bad" onClick={() => onChange(value.filter((x) => x !== v))}>
                <X size={14} />
              </button>
            </li>
          ))}
        </ul>
      )}
      {field.only ? (
        <select id={id} aria-invalid={invalid} className="field" value="" disabled={left.length === 0} onChange={(e) => onChange([...value, e.target.value])}>
          <option value="">{left.length ? "Add…" : "Nothing left to add"}</option>
          {left.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label ?? o.value}
            </option>
          ))}
        </select>
      ) : (
        <input
          id={id}
          aria-invalid={invalid}
          className="field"
          list={left.length ? `${id}-list` : undefined}
          value={text}
          placeholder={field.placeholder ?? "Type and press Enter"}
          onChange={(e) => setText(e.target.value)}
          onBlur={() => add(text)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && text) {
              e.preventDefault();
              add(text);
            }
          }}
        />
      )}
    </div>
  );
}

function Items({ field, value, onChange, config }: { field: Field; value: Item[]; onChange: (v: Item[]) => void; config: Config }) {
  const many = (field.fields?.length ?? 0) > 3; // needs two lines for each entry
  return (
    <div className={many ? "space-y-5" : "space-y-2"}>
      {value.map((entry, i) => (
        <div key={i} className={`flex gap-2 ${many ? "items-start" : "items-end"}`}>
          <div className={many ? "grid min-w-0 flex-1 grid-cols-2 items-end gap-2 sm:grid-cols-3" : "flex min-w-0 flex-1 flex-wrap items-end gap-2"}>
            {field.fields?.map((f) => (
              <div key={f.key} className={many ? "min-w-0" : "min-w-24 flex-1"}>
                <Input field={f} item={flatten(entry, field.fields ?? [])} config={config} onChange={(v) => onChange(value.map((e, j) => (j === i ? unflatten({ ...flatten(e, field.fields ?? []), [f.key]: v }, field.fields ?? []) : e)))} />
              </div>
            ))}
          </div>
          <IconButton label="Remove" className={`shrink-0 ${many ? "mt-7" : "mb-1"}`} onClick={() => onChange(value.filter((_, j) => j !== i))}>
            <X size={16} />
          </IconButton>
        </div>
      ))}
      <Button onClick={() => onChange([...value, field.fresh ?? Object.fromEntries((field.fields ?? []).map((f) => [f.key, f.type === "list" ? [] : f.type === "check" ? undefined : ""]))])}>Add</Button>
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
  const value = item[field.key];
  const options = field.options?.(config, item) ?? [];
  const invalid = problems.length > 0;
  const common = { id, disabled, "aria-invalid": invalid, "aria-describedby": `${id}-help`, className: "field" };
  const help = (
    <div id={`${id}-help`}>
      {problems.map((p) => (
        <p key={p} className="mt-1.5 text-sm text-bad">
          {p}
        </p>
      ))}
      {field.help && <p className="mt-1.5 text-xs text-soft">{field.help}</p>}
    </div>
  );
  // A shared setting can also be left to each firewall, which is not the same as off.
  if (field.type === "check" && scope.kind === "shared" && !entry) {
    return (
      <div>
        <label htmlFor={id} className="mb-2 block text-sm font-medium text-ink-2">
          {field.label}
        </label>
        <select {...common} value={typeof value === "boolean" ? String(value) : ""} onChange={(e) => onChange(e.target.value === "" ? undefined : e.target.value === "true")}>
          <option value="">As each firewall has it</option>
          <option value="true">On</option>
          <option value="false">Off</option>
        </select>
        {help}
      </div>
    );
  }
  if (field.type === "check") {
    return (
      <div>
        <Check checked={value === true} disabled={disabled} aria-describedby={`${id}-help`} onChange={(e) => onChange(e.target.checked || undefined)}>
          {field.label}
        </Check>
        {help}
      </div>
    );
  }
  let input;
  switch (field.type) {
    case "choice":
      input = (
        <select {...common} value={(value as string) ?? ""} onChange={(e) => onChange(e.target.value || (field.none ? undefined : ""))}>
          {(field.none || !value) && <option value="">{field.none ? (scope.kind === "shared" && !entry ? `As each firewall has it. Without a choice there: ${field.none}` : field.none) : "Choose…"}</option>}
          {options.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label ?? o.value}
            </option>
          ))}
        </select>
      );
      break;
    case "list":
      input = <List field={field} id={id} invalid={invalid} value={(value as string[]) ?? []} onChange={onChange} options={options} />;
      break;
    case "items":
      input = (
        <InEntry value={true}>
          <Items field={field} value={(value as Item[]) ?? []} onChange={onChange} config={config} />
        </InEntry>
      );
      break;
    case "paragraphs":
      // Each line is an entry. Empty ones stay while typing, and Section drops them.
      input = <textarea {...common} rows={6} value={((value as string[]) ?? []).join("\n")} placeholder={field.placeholder} onChange={(e) => onChange(e.target.value === "" ? undefined : e.target.value.split("\n"))} />;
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
      input = (
        <input
          {...common}
          type={field.type ?? "text"}
          autoComplete={field.type === "password" ? "new-password" : "off"}
          list={options.length ? `${id}-list` : undefined}
          value={(value as string | number) ?? ""}
          placeholder={field.placeholder}
          onChange={(e) => onChange(number ? (e.target.value === "" ? undefined : Number(e.target.value)) : e.target.value || (given.type === "choice" && given.none ? undefined : ""))}
        />
      );
    }
  }
  return (
    <div>
      <label htmlFor={id} className="mb-2 block text-sm font-medium text-ink-2">
        {field.label}
      </label>
      {input}
      {options.length > 0 && (!field.type || (field.type === "list" && !field.only)) && (
        <datalist id={`${id}-list`}>
          {options.map((o) => (
            <option key={o.value} value={o.value} />
          ))}
        </datalist>
      )}
      {help}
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

/** Edits one entry in a dialog. onSave returns a promise that rejects when the draft was not stored. */
export function Editor({ title, fields, initial, config, problems = [], path = [], keyField, taken, onSave, onClose, children }: {
  title: string;
  fields: Field[];
  initial: Item;
  config: Config;
  problems?: Problem[];
  path?: string[];
  keyField?: string;
  taken?: string[];
  onSave: (item: Item) => Promise<unknown>;
  onClose: () => void;
  children?: ReactNode;
}) {
  const [item, setItem] = useState(() => flatten(initial, fields));
  // What the inputs hold now, also before the next render.
  const latest = useRef(item);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const shown = fields.filter((f) => f.show?.(item) ?? true);
  const save = async () => {
    // A list takes the typed value when it loses the focus.
    (document.activeElement as HTMLElement | null)?.blur();
    const item = latest.current;
    const key = keyField ? String(item[keyField] ?? "").trim() : "";
    if (keyField && !key) return setError(`Enter: ${fields.find((f) => f.key === keyField)?.label.toLowerCase()}`);
    if (taken?.includes(key)) return setError(`${key} already exists`);
    // Leave out what the chosen type does not use.
    const kept = Object.fromEntries(Object.entries(item).filter(([k, v]) => v !== undefined && (shown.some((f) => f.key === k) || !fields.some((f) => f.key === k))));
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
  return (
    <Dialog title={title} onClose={onClose}>
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        {error && <Notice tone="bad">{error}</Notice>}
        <InEntry value={Boolean(keyField)}>
          {shown.map((f) => (
            <Input
              key={f.key}
              field={f}
              item={item}
              config={config}
              onChange={(v) => {
                latest.current = { ...latest.current, [f.key]: v };
                setItem(latest.current);
              }}
              problems={path.length ? problems.filter((p) => samePath(p.path, [...path, ...f.key.split(".")])).map((p) => p.message) : []}
            />
          ))}
        </InEntry>
        {children}
        <div className="flex justify-end gap-2 border-t border-line pt-5">
          <Button onClick={onClose}>Cancel</Button>
          {/* Keeps the focus where it is, or the button could move away under the pointer before the click. */}
          <Button look="main" type="submit" disabled={saving} onMouseDown={(e) => e.preventDefault()}>
            Save to draft
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
