import { useQuery } from "@tanstack/react-query";
import { Printer, Trash2 } from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { client, type Config, samePath, take, useAction, useDraft, useEdit, useRights } from "../api";
import { type Field, Input, type Item } from "../form";
import type { components } from "../schema";
import { Button, Cell, Dialog, IconButton, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { names } from "./collections";
import { live as onFirewall } from "../scope";

type Voucher = components["schemas"]["Voucher"];

const has = (i: Item, method: string) => ((i.methods as string[]) ?? []).includes(method);

const settings: Field[] = [
  { key: "enabled", label: "Guests sign in before they get further", type: "check" },
  { key: "zones", label: "Zones with guests", type: "list", only: true, options: names("zones"), help: "Every device there sees the page first. Policies still decide where guests may go after that" },
  {
    key: "methods",
    label: "How guests get in",
    type: "list",
    only: true,
    options: () => [
      { value: "terms", label: "terms: anyone who presses the button" },
      { value: "voucher", label: "voucher: with a code you hand out" },
      { value: "user", label: "user: with a name and password" },
    ],
    help: "Any of these is enough",
  },
  { key: "users", label: "Who may sign in with a password", type: "list", only: true, options: (c: Config) => [...c.groups, ...c.users].map((x) => ({ value: x.name })), show: (i) => has(i, "user"), help: "Users and groups" },
  { key: "hours", label: "Hours until a device signs in again", type: "number", placeholder: "24", help: "A voucher has its own time" },
  { key: "title", label: "Name of the network", placeholder: "Guest Wi-Fi", help: "At the top of the page" },
  { key: "welcome", label: "Welcome text" },
  { key: "terms", label: "Terms", type: "paragraphs", help: "Guests accept them when they connect. Each line is a paragraph" },
  { key: "destination", label: "Web page to offer afterwards", placeholder: "https://example.com" },
  {
    key: "certificate",
    label: "Certificate of the page",
    type: "choice",
    none: "None, the page has no encryption",
    options: (c) => (c.certificates ?? []).map((x) => ({ value: x.name })),
    help: "Its first name becomes the address of the page. Signing in with a password needs one",
  },
  { key: "allow", label: "Reachable without signing in", type: "list", only: true, options: names("addresses"), help: "Address objects, such as your own website. A policy must allow it too" },
  { key: "devices", label: "Devices that never sign in", type: "list", only: true, options: (c) => c.devices.map((d) => ({ value: d.name })), help: "Such as a printer or a television" },
];

function Settings() {
  const { data } = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const [item, setItem] = useState<Item | null>(null);
  if (!data) return null;
  const now = item ?? ((data.config.guestAccess ?? {}) as Item);
  const save = (e: FormEvent) => {
    e.preventDefault();
    const kept: Item = Object.fromEntries(Object.entries(now).filter(([, v]) => v !== "" && v !== undefined));
    if (kept.terms) kept.terms = (kept.terms as string[]).map((t) => t.trim()).filter(Boolean);
    void edit.mutateAsync((c) => void (c.guestAccess = kept)).then(() => setItem(null), () => {});
  };
  return (
    <Panel title="Settings">
      <form className="max-w-2xl space-y-5 p-5" onSubmit={save}>
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        {settings
          .filter((f) => f.show?.(now) ?? true)
          .map((f) => (
            <Input
              key={f.key}
              field={f}
              item={now}
              config={data.config}
              onChange={(v) => setItem({ ...now, [f.key]: v })}
              problems={data.problems.filter((p) => samePath(p.path, ["guestAccess", f.key])).map((p) => p.message)}
            />
          ))}
        <div className="flex justify-end gap-2">
          {item && <Button onClick={() => setItem(null)}>Undo</Button>}
          <Button look="main" type="submit" disabled={!item || !operate || edit.isPending}>
            Save to draft
          </Button>
        </div>
      </form>
    </Panel>
  );
}

function Live() {
  const s = useQuery({ queryKey: ["guests"], queryFn: () => take(client.GET("/status/guests")), refetchInterval: 5000, enabled: onFirewall });
  const end = useAction((mac: string) => take(client.DELETE("/status/guests/devices/{mac}", { params: { path: { mac } } })));
  const { operate } = useRights();
  const error = s.error ?? end.error;
  if (!s.data?.enabled) return error ? <Notice tone="bad">{error.message}</Notice> : null;
  return (
    <>
      {error && <Notice tone="bad">{error.message}</Notice>}
      {s.data.error && <Notice tone="bad">{s.data.error}</Notice>}
      <Panel title="Signed in now">
        <Table head={["Device", "Addresses", "Came in with", "Since", "Until", ""]} empty="No guests are signed in.">
          {s.data.devices.map((d) => (
            <tr key={d.mac}>
              <Cell>
                {d.hostname && <p>{d.hostname}</p>}
                <p className={`font-mono ${d.hostname ? "text-xs text-soft" : ""}`}>{d.mac}</p>
              </Cell>
              <Cell className="font-mono">
                {d.addresses.map((a) => (
                  <p key={a}>{a}</p>
                ))}
              </Cell>
              <Cell>
                {d.user ? `user ${d.user}` : d.voucher ? <>voucher ending in <span className="font-mono">{d.voucher}</span></> : "terms"}
                {d.description && <p className="text-xs text-soft">{d.description}</p>}
              </Cell>
              <Cell className="whitespace-nowrap">{when(d.since)}</Cell>
              <Cell className="whitespace-nowrap">{when(d.until)}</Cell>
              <Cell className="w-0 py-1">
                {operate && (
                  <Button look="danger" aria-label={`Sign out ${d.hostname ?? d.mac}`} disabled={end.isPending} onClick={() => end.mutate(d.mac)}>
                    Sign out
                  </Button>
                )}
              </Cell>
            </tr>
          ))}
        </Table>
      </Panel>
    </>
  );
}

const life = (v: Voucher) => (v.hours % 24 === 0 ? `${v.hours / 24} day${v.hours === 24 ? "" : "s"}` : `${v.hours} hour${v.hours === 1 ? "" : "s"}`);

/** Cards to cut out, which only the printer sees. */
function Cards({ vouchers, title, onDone }: { vouchers: Voucher[]; title: string; onDone: () => void }) {
  useEffect(() => {
    const root = document.getElementById("root");
    root?.classList.add("print:hidden");
    window.addEventListener("afterprint", onDone);
    window.print();
    return () => {
      root?.classList.remove("print:hidden");
      window.removeEventListener("afterprint", onDone);
    };
  }, [onDone]);
  return createPortal(
    <div className="hidden grid-cols-3 gap-3 bg-white p-4 text-black print:grid">
      {vouchers.map((v) => (
        <div key={v.code} className="break-inside-avoid rounded-md border border-dashed border-black p-4 text-center">
          <p className="text-sm font-semibold">{title}</p>
          <p className="my-3 font-mono text-xl font-semibold">{v.code}</p>
          <p className="text-xs">
            {life(v)} from the first use, {v.devices === 1 ? "one device" : `${v.devices} devices`}
          </p>
          {v.description && <p className="text-xs">{v.description}</p>}
        </div>
      ))}
    </div>,
    document.body,
  );
}

const voucherFields: Field[] = [
  { key: "count", label: "How many", type: "number", placeholder: "1" },
  { key: "hours", label: "Hours from the first use", type: "number", placeholder: "24" },
  { key: "devices", label: "Devices for each", type: "number", placeholder: "1" },
  { key: "useWithinDays", label: "Days until an unused one ends", type: "number", placeholder: "365" },
  { key: "description", label: "What they are for", placeholder: "Room 12" },
];

function Create({ config, onPrint, onClose }: { config: Config; onPrint: (v: Voucher[]) => void; onClose: () => void }) {
  const [item, setItem] = useState<Item>({});
  const add = useAction((body: components["schemas"]["VoucherRequest"]) => take(client.POST("/status/guests/vouchers", { body })));
  if (add.data)
    return (
      <Dialog title="New vouchers" onClose={onClose}>
        <ul className="space-y-1 font-mono text-lg">
          {add.data.map((v) => (
            <li key={v.code}>{v.code}</li>
          ))}
        </ul>
        <div className="mt-6 flex justify-end gap-2">
          <Button onClick={onClose}>Close</Button>
          <Button look="main" onClick={() => onPrint(add.data)}>
            Print
          </Button>
        </div>
      </Dialog>
    );
  return (
    <Dialog title="Make vouchers" onClose={onClose}>
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate(Object.fromEntries(Object.entries(item).filter(([, v]) => v !== "" && v !== undefined)));
        }}
      >
        {add.error && <Notice tone="bad">{add.error.message}</Notice>}
        {voucherFields.map((f) => (
          <Input key={f.key} field={f} item={item} config={config} onChange={(v) => setItem({ ...item, [f.key]: v })} />
        ))}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit" disabled={add.isPending}>
            Make
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

const tones = { unused: "good", used: "plain", over: "warn" } as const;

function Vouchers() {
  const { data } = useDraft();
  const list = useQuery({ queryKey: ["vouchers"], queryFn: () => take(client.GET("/status/guests/vouchers")), refetchInterval: 10000, enabled: onFirewall });
  const drop = useAction((code: string) => take(client.DELETE("/status/guests/vouchers/{code}", { params: { path: { code } } })));
  const [making, setMaking] = useState(false);
  const [cards, setCards] = useState<Voucher[] | null>(null);
  const [done] = useState(() => () => setCards(null));
  if (!data || !list.data) return list.error ? <Notice tone="bad">{list.error.message}</Notice> : null;
  if (list.data.length === 0 && !data.config.guestAccess?.methods?.includes("voucher")) return null;
  const unused = list.data.filter((v) => v.state === "unused");
  return (
    <Panel title="Vouchers">
      {drop.error && <Notice tone="bad">{drop.error.message}</Notice>}
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
        <p className="text-sm text-soft">Codes to hand out. They work at once, without a commit.</p>
        <div className="flex gap-2">
          {unused.length > 0 && (
            <Button onClick={() => setCards(unused)}>
              <Printer size={16} aria-hidden /> Print unused
            </Button>
          )}
          <Button look="main" onClick={() => setMaking(true)}>
            Make vouchers
          </Button>
        </div>
      </div>
      <Table head={["Code", "State", "Time", "Devices", "Ends", "For", ""]} empty="No vouchers yet.">
        {list.data.map((v) => (
          <tr key={v.code}>
            <Cell className="font-mono whitespace-nowrap">{v.code}</Cell>
            <Cell>
              <Tag tone={tones[v.state]}>{v.state}</Tag>
            </Cell>
            <Cell className="whitespace-nowrap">{life(v)}</Cell>
            <Cell className="whitespace-nowrap">
              {v.used} of {v.devices}
            </Cell>
            <Cell className="whitespace-nowrap">{when(v.until ?? v.useBefore)}</Cell>
            <Cell>{v.description ?? "—"}</Cell>
            <Cell className="w-0 py-1">
              <IconButton label={`Delete ${v.code} and sign out its devices`} disabled={drop.isPending} onClick={() => drop.mutate(v.code)}>
                <Trash2 size={16} />
              </IconButton>
            </Cell>
          </tr>
        ))}
      </Table>
      {making && <Create config={data.config} onClose={() => setMaking(false)} onPrint={setCards} />}
      {cards && <Cards vouchers={cards} title={data.config.guestAccess?.title ?? "Guest Wi-Fi"} onDone={done} />}
    </Panel>
  );
}

export function Guests() {
  const { operate } = useRights();
  return (
    <>
      <PageHead title="Guest Wi-Fi" about="Guests see a page of this firewall first. They accept your terms, enter a voucher or sign in, and only then get further." />
      <div className="space-y-5">
        {onFirewall && <Live />}
        {onFirewall && operate && <Vouchers />}
        <Settings />
      </div>
    </>
  );
}
