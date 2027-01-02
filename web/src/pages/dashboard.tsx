import { useQuery } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, Copy, EllipsisVertical, GripVertical, LayoutDashboard, Maximize2, Plus, RotateCcw, Settings2, Trash2 } from "lucide-react";
import { type CSSProperties, type KeyboardEvent, type PointerEvent, type ReactNode, useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { client, take, useDraft, useInterfaces, useStatus } from "../api";
import { type Range, ranges, storedRange, storeRange } from "../card";
import { groups, kinds, titleOfCard } from "../cards";
import { brought, type Card, fresh, useDesk } from "../desk";
import { Select } from "../picker";
import { Button, Choice, Dialog, IconButton, Notice, PageHead } from "../ui";

const gap = 12;
const row = 88;
const biggest = 8; // rows
const between = (low: number, v: number, high: number) => Math.min(high, Math.max(low, v));

/** A few things to do with something, in a small menu. */
export function Actions({ label, children, className = "" }: { label: string; children: (close: () => void) => ReactNode; className?: string }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const away = (e: Event) => {
      if (e instanceof globalThis.KeyboardEvent ? e.key === "Escape" : !ref.current?.contains(e.target as globalThis.Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", away);
    document.addEventListener("keydown", away);
    return () => {
      document.removeEventListener("pointerdown", away);
      document.removeEventListener("keydown", away);
    };
  }, [open]);
  return (
    <div ref={ref} className={`relative ${className}`} data-open={open || undefined}>
      <IconButton label={label} aria-expanded={open} onClick={() => setOpen(!open)}>
        <EllipsisVertical size={14} />
      </IconButton>
      {open && <div className="absolute top-full right-0 z-30 mt-1 w-56 rounded-md border border-line-strong bg-raised p-1.5 shadow-2xl">{children(() => setOpen(false))}</div>}
    </div>
  );
}

export const Act = ({ icon: Icon, onClick, disabled, children }: { icon: typeof Copy; onClick: () => void; disabled?: boolean; children: ReactNode }) => (
  <button type="button" disabled={disabled} className="flex w-full items-center gap-2.5 rounded-sm px-2 py-1.5 text-left text-sm text-ink-2 hover:bg-hover disabled:opacity-40" onClick={onClick}>
    <Icon size={14} aria-hidden className="shrink-0 text-soft" /> {children}
  </button>
);

/** Steps of a size, with a number between them. */
function Steps({ label, value, top, onChange }: { label: string; value: number; top: number; onChange: (v: number) => void }) {
  return (
    <p className="flex items-center justify-between px-2 py-1 text-sm text-soft">
      {label}
      <span className="flex items-center gap-1">
        <Button className="compact w-[var(--control)] p-0!" aria-label={`${label}: less`} disabled={value <= 1} onClick={() => onChange(value - 1)}>
          −
        </Button>
        <span className="w-7 text-center text-ink tabular-nums">{value}</span>
        <Button className="compact w-[var(--control)] p-0!" aria-label={`${label}: more`} disabled={value >= top} onClick={() => onChange(value + 1)}>
          +
        </Button>
      </span>
    </p>
  );
}

type Hold = { id: string; order: string[] } | null;

function Frame({ card, range, held, first, final, others, onHold, onSize, onMove, onChange, onRemove, onCopy, onSettings, onEnlarge }: {
  card: Card; range: Range; held: boolean; first: boolean; final: boolean;
  others: { id: string; name: string }[];
  onHold: (e: PointerEvent<HTMLElement>) => void;
  onSize: (e: PointerEvent<HTMLElement>) => void;
  onMove: (by: number) => void;
  onChange: (c: Partial<Card>) => void;
  onRemove: () => void;
  onCopy: (to?: string) => void;
  onSettings: () => void;
  onEnlarge: () => void;
}) {
  const kind = kinds[card.kind];
  const title = titleOfCard(card);
  const small = kind?.small && card.height === 1;
  const to = typeof kind?.to === "function" ? kind.to(card, range) : kind?.to;
  const Body = kind?.Body;
  return (
    <section data-card={card.id} aria-label={title} className={`az-card group/card relative flex min-w-0 flex-col ${held ? "opacity-50 outline-2 outline-link" : ""}`} style={{ "--w": card.width, "--w2": card.width <= 3 ? 6 : 12, gridRow: `span ${card.height}` } as CSSProperties}>
      <header className={`flex items-center gap-1 ${small ? "px-4 pt-2" : "h-9 shrink-0 border-b border-line px-4"} pointer-fine:cursor-grab`}
        // With a finger, only the handle moves it, so the page still scrolls.
        onPointerDown={(e) => e.pointerType === "mouse" && e.button === 0 && !(e.target as Element).closest("a, button") && !e.currentTarget.querySelector("[data-open]")?.contains(e.target as Node) && onHold(e)}
      >
        <h2 className={`min-w-0 flex-1 truncate ${small ? "text-xs text-soft" : "text-sm font-semibold"}`}>
          {to ? (
            <Link to={to} className={`hover:underline ${small ? "text-soft!" : "text-ink!"}`} title="Open the page about it">
              {title}
            </Link>
          ) : (
            title
          )}
        </h2>
        <span className={`-mr-2 flex items-center opacity-0 transition-opacity group-focus-within/card:opacity-100 group-hover/card:opacity-100 has-data-open:opacity-100 pointer-coarse:opacity-100 ${small ? "absolute top-1 right-3 bg-panel" : ""}`}>
          <button
            type="button"
            aria-label={`Move ${title}`}
            title="Drag to another place, or use the arrow keys"
            className="cursor-grab touch-none rounded-sm p-1 text-soft hover:text-ink active:cursor-grabbing"
            onPointerDown={onHold}
            onKeyDown={(e: KeyboardEvent) => {
              const by = e.key === "ArrowLeft" || e.key === "ArrowUp" ? -1 : e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : 0;
              if (!by) return;
              e.preventDefault();
              onMove(by);
            }}
          >
            <GripVertical size={14} aria-hidden />
          </button>
          <Actions label={`Settings of ${title}`} className="compact">
            {(close) => {
              const run = (f: () => void) => () => {
                close();
                f();
              };
              return (
                <>
                  <Act icon={Settings2} onClick={run(onSettings)}>Title and settings</Act>
                  <Act icon={Maximize2} onClick={run(onEnlarge)}>Show large</Act>
                  <hr className="my-1 border-line" />
                  <Steps label="Width" value={card.width} top={12} onChange={(width) => onChange({ width })} />
                  <Steps label="Height" value={card.height} top={biggest} onChange={(height) => onChange({ height })} />
                  <hr className="my-1 border-line" />
                  <Act icon={ArrowUp} disabled={first} onClick={() => onMove(-1)}>Move forward</Act>
                  <Act icon={ArrowDown} disabled={final} onClick={() => onMove(1)}>Move back</Act>
                  <Act icon={Copy} onClick={run(() => onCopy())}>Duplicate</Act>
                  {others.map((o) => (
                    <Act key={o.id} icon={LayoutDashboard} onClick={run(() => onCopy(o.id))}>Copy to {o.name}</Act>
                  ))}
                  <hr className="my-1 border-line" />
                  <Act icon={Trash2} onClick={run(onRemove)}>Remove from dashboard</Act>
                </>
              );
            }}
          </Actions>
        </span>
      </header>
      <div className={`min-h-0 flex-1 ${card.height === 1 ? "overflow-hidden" : ""}`}>{Body ? <Body card={card} range={range} /> : <p className="grid h-full place-items-center px-4 text-center text-sm text-soft">This version does not have this card.</p>}</div>
      <span
        role="presentation"
        title="Drag to change the size"
        className="absolute right-0 bottom-0 size-4 cursor-nwse-resize touch-none opacity-0 group-hover/card:opacity-100 max-lg:hidden"
        style={{ background: "linear-gradient(135deg, transparent 55%, var(--color-line-strong) 55% 65%, transparent 65% 75%, var(--color-line-strong) 75% 85%, transparent 85%)" }}
        onPointerDown={onSize}
      />
    </section>
  );
}

/** Cards to put on a dashboard. It stays open, because one rarely adds just one. */
function AddCards({ cards, onAdd, onClose }: { cards: Card[]; onAdd: (kind: string, options?: Record<string, string>) => void; onClose: () => void }) {
  const [search, setSearch] = useState("");
  const words = search.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const all = Object.entries(kinds).flatMap(([name, k]) =>
    (k.also ?? [undefined]).map((options) => {
      const title = titleOfCard({ id: "", kind: name, width: 1, height: 1, options });
      return { key: name + JSON.stringify(options ?? ""), name, options, group: k.group, title, about: k.about, n: cards.filter((c) => c.kind === name && Object.entries(options ?? {}).every(([a, b]) => c.options?.[a] === b)).length };
    }),
  );
  const found = all.filter((a) => words.every((w) => `${a.title} ${a.about} ${a.group}`.toLowerCase().includes(w)));
  return (
    <Dialog title="Add cards" onClose={onClose} side>
      <input autoFocus type="search" aria-label="Search cards" className="field mb-4" placeholder="Traffic, security, devices" value={search} onChange={(e) => setSearch(e.target.value)} />
      {groups.map((g) => {
        const of = found.filter((f) => f.group === g);
        return (
          of.length > 0 && (
            <section key={g} className="mb-4">
              <h3 className="az-eyebrow mb-1.5">{g}</h3>
              <ul className="grid gap-1.5 sm:grid-cols-2">
                {of.map((f) => (
                  <li key={f.key}>
                    <button type="button" aria-label={`Add ${f.title}`} className="group flex h-full w-full items-start gap-2 rounded-md border border-line bg-panel px-3 py-2 text-left hover:border-link" onClick={() => onAdd(f.name, f.options)}>
                      <span className="min-w-0 flex-1">
                        <span className="block text-sm font-medium text-ink">{f.title}</span>
                        <span className="block text-xs text-soft">{f.about}</span>
                        {f.n > 0 && <span className="block text-xs text-good">{f.n === 1 ? "On this dashboard" : `${f.n} on this dashboard`}</span>}
                      </span>
                      <Plus size={15} aria-hidden className="mt-0.5 shrink-0 text-soft group-hover:text-link" />
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          )
        );
      })}
      {!found.length && <p className="py-3 text-center text-sm text-soft">No card like that.</p>}
    </Dialog>
  );
}

function CardSettings({ card, onSave, onClose }: { card: Card; onSave: (c: Partial<Card>) => void; onClose: () => void }) {
  const config = useDraft().data?.config;
  const [title, setTitle] = useState(card.title ?? "");
  const [options, setOptions] = useState(card.options ?? {});
  const kind = kinds[card.kind];
  return (
    <Dialog title={titleOfCard(card)} onClose={onClose}>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          const kept = Object.fromEntries(Object.entries(options).filter(([, v]) => v));
          onSave({ title: title.trim() || undefined, options: Object.keys(kept).length ? kept : undefined });
          onClose();
        }}
      >
        {config &&
          kind?.options?.map((o) => (
            <label key={o.key} className="block text-sm font-medium text-ink-2">
              {o.label}
              <Select className="mt-1.5" value={options[o.key] ?? ""} onChange={(v) => setOptions({ ...options, [o.key]: v })} options={[...(o.none ? [{ value: "", label: o.none }] : []), ...o.of(config)]} />
            </label>
          ))}
        <label className="block text-sm font-medium text-ink-2">
          Title
          <input className="field mt-1.5" maxLength={60} placeholder={titleOfCard({ ...card, title: undefined, options })} value={title} onChange={(e) => setTitle(e.target.value)} />
        </label>
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit">
            Save
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** Asks for the name of a dashboard. */
export function NameDashboard({ title, name = "", onSave, onClose }: { title: string; name?: string; onSave: (name: string) => void; onClose: () => void }) {
  const { dashboards } = useDesk();
  const [text, setText] = useState(() => {
    let n = dashboards.length + 1;
    while (dashboards.some((d) => d.name === `Dashboard ${n}`)) n++;
    return name || `Dashboard ${n}`;
  });
  return (
    <Dialog title={title} onClose={onClose}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (!text.trim()) return;
          onClose();
          onSave(text.trim());
        }}
      >
        <label className="block text-sm font-medium text-ink-2">
          Name
          <input autoFocus onFocus={(e) => e.target.select()} required maxLength={40} className="field mt-1.5" placeholder="Living room, guests, work" value={text} onChange={(e) => setText(e.target.value)} />
        </label>
        <div className="mt-4 flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit">
            Save
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** What is wrong with the firewall stands above every dashboard. */
function Troubles() {
  const status = useStatus();
  const interfaces = useInterfaces().data ?? [];
  const machine = useQuery({ queryKey: ["hardware-problems"], queryFn: () => take(client.GET("/status/hardware")), refetchInterval: 60_000 });
  const s = status.data;
  return (
    <div className="mb-3 space-y-2 empty:hidden">
      {status.error && <Notice tone="bad">{status.error.message}</Notice>}
      {s?.fault && <Notice tone="bad">The running configuration is not fully in force: {s.fault}</Notice>}
      {s?.notice && <Notice tone="warn">{s.notice}</Notice>}
      {machine.data?.problems.map((p) => (
        <Notice key={p.text} tone={p.severe ? "bad" : "warn"}>
          <span>
            {p.text}. <Link to="/hardware">Hardware</Link>
          </span>
        </Notice>
      ))}
      {interfaces.filter((i) => i.problem).map((i) => (
        <Notice key={i.name} tone="warn">{i.name}: {i.problem}</Notice>
      ))}
    </div>
  );
}

export function DashboardPage() {
  const desk = useDesk();
  const { id } = useParams();
  const go = useNavigate();
  const grid = useRef<HTMLDivElement>(null);
  const [range, setRange] = useState(storedRange);
  const [adding, setAdding] = useState(false);
  const [naming, setNaming] = useState<"" | "new" | "rename">("");
  const [leaving, setLeaving] = useState<"" | "dashboard" | "all">("");
  const [setting, setSetting] = useState("");
  const [large, setLarge] = useState("");
  const [hold, setHold] = useState<Hold>(null);
  const [size, setSize] = useState<{ id: string; width: number; height: number } | null>(null);
  const [said, setSaid] = useState("");
  const d = id ? desk.dashboards.find((x) => x.id === id) : desk.dashboards[0];
  if (!desk.loaded) return null;
  if (!d)
    return (
      <PageHead title="No such dashboard" about="Somebody deleted it, or it belongs to another person.">
        <Link to="/">Open the first dashboard</Link>
      </PageHead>
    );

  const change = (f: (cards: Card[]) => Card[] | void) =>
    desk.change((all) => {
      const mine = all.dashboards.find((x) => x.id === d.id);
      if (mine) mine.cards = f(mine.cards) ?? mine.cards;
    });
  const one = (card: string, c: Partial<Card>) => change((all) => void Object.assign(all.find((x) => x.id === card) ?? {}, c));
  const move = (card: string, by: number) => {
    const at = d.cards.findIndex((x) => x.id === card);
    const to = at + by;
    if (to < 0 || to >= d.cards.length) return;
    setSaid(`${titleOfCard(d.cards[at]!)} is now ${to + 1} of ${d.cards.length}`);
    change((all) => void all.splice(to, 0, ...all.splice(at, 1)));
  };
  const add = (kind: string, options?: Record<string, string>) => {
    const k = kinds[kind]!;
    change((all) => void all.push({ id: fresh(), kind, width: k.width, height: k.height, ...(options && { options }) }));
    setSaid(`${titleOfCard({ id: "", kind, width: 1, height: 1, options })} was added`);
  };
  const create = (name: string, cards: Card[] = []) => {
    const made = fresh();
    desk.change((all) => void all.dashboards.push({ id: made, name, cards: structuredClone(cards) }));
    void go(`/dashboards/${made}`);
  };

  /** Follows the pointer until it is let go. */
  const follow = (e: PointerEvent<HTMLElement>, moved: (e: globalThis.PointerEvent) => void, done: (ok: boolean) => void) => {
    e.preventDefault();
    const end = (ok: boolean) => () => {
      document.removeEventListener("pointermove", moved);
      document.removeEventListener("pointerup", up);
      document.removeEventListener("pointercancel", off);
      document.removeEventListener("keydown", key);
      done(ok);
    };
    const up = end(true);
    const off = end(false);
    const key = (k: globalThis.KeyboardEvent) => k.key === "Escape" && off();
    document.addEventListener("pointermove", moved);
    document.addEventListener("pointerup", up);
    document.addEventListener("pointercancel", off);
    document.addEventListener("keydown", key);
  };
  const startMove = (card: string) => (e: PointerEvent<HTMLElement>) => {
    if (e.button !== 0) return;
    let order = d.cards.map((c) => c.id);
    let over = card;
    setHold({ id: card, order });
    follow(
      e,
      (p) => {
        const by = p.clientY < 90 ? -14 : p.clientY > window.innerHeight - 50 ? 14 : 0;
        if (by) window.scrollBy(0, by);
        const at = document.elementFromPoint(p.clientX, p.clientY)?.closest<HTMLElement>("[data-card]")?.dataset.card;
        // The others make room, so the same card can be below the pointer again without a step of it.
        if (!at || at === over) return;
        over = at;
        if (at === card) return;
        const to = order.indexOf(at);
        order = order.filter((x) => x !== card);
        order.splice(to, 0, card);
        setHold({ id: card, order });
      },
      (ok) => {
        setHold(null);
        if (ok) change((all) => order.flatMap((x) => all.find((c) => c.id === x) ?? []));
      },
    );
  };
  const startSize = (card: Card) => (e: PointerEvent<HTMLElement>) => {
    if (e.button !== 0) return;
    const box = e.currentTarget.closest("section")!.getBoundingClientRect();
    const column = (grid.current!.clientWidth + gap) / 12;
    let next = { width: card.width, height: card.height };
    setSize({ id: card.id, ...next });
    follow(
      e,
      (p) => {
        next = { width: between(1, Math.round((p.clientX - box.left + gap) / column), 12), height: between(1, Math.round((p.clientY - box.top + gap) / (row + gap)), biggest) };
        setSize({ id: card.id, ...next });
      },
      (ok) => {
        setSize(null);
        if (ok) one(card.id, next);
      },
    );
  };

  const shown = (hold ? hold.order.flatMap((x) => d.cards.find((c) => c.id === x) ?? []) : d.cards).map((c) => (size?.id === c.id ? { ...c, width: size.width, height: size.height } : c));
  const others = desk.dashboards.filter((x) => x.id !== d.id);
  const set = d.cards.find((c) => c.id === setting);
  const big = d.cards.find((c) => c.id === large);
  const Big = big && kinds[big.kind]?.Body;
  return (
    <>
      <PageHead title={d.name}>
        <Choice
          label="How far back"
          value={range}
          options={ranges}
          onChange={(v) => {
            setRange(v);
            storeRange(v);
          }}
        />
        <Button aria-label="Add cards" onClick={() => setAdding(true)}>
          <Plus size={16} aria-hidden /> <span className="max-sm:hidden">Add cards</span>
        </Button>
        <Actions label={`Change the dashboard ${d.name}`} className="self-center">
          {(close) => {
            const run = (f: () => void) => () => {
              close();
              f();
            };
            return (
              <>
                <Act icon={Plus} onClick={run(() => setNaming("new"))}>New dashboard</Act>
                <Act icon={Settings2} onClick={run(() => setNaming("rename"))}>Rename</Act>
                <Act icon={Copy} onClick={run(() => create(`${d.name} 2`, d.cards))}>Duplicate</Act>
                <Act icon={ArrowUp} disabled={desk.dashboards[0] === d} onClick={run(() => {
                  desk.change((all) => void all.dashboards.unshift(...all.dashboards.splice(all.dashboards.findIndex((x) => x.id === d.id), 1)));
                  void go("/");
                })}>Open it first after sign-in</Act>
                <hr className="my-1 border-line" />
                <Act icon={Trash2} disabled={desk.dashboards.length < 2} onClick={run(() => setLeaving("dashboard"))}>Delete</Act>
                <Act icon={RotateCcw} disabled={!desk.own} onClick={run(() => setLeaving("all"))}>Reset all dashboards</Act>
              </>
            );
          }}
        </Actions>
      </PageHead>
      {desk.error && (
        <div className="mb-3">
          <Notice tone="bad">Your dashboards could not be loaded or saved: {desk.error.message}</Notice>
        </div>
      )}
      <Troubles />
      {d.cards.length ? (
        <div ref={grid} data-board className={`grid grid-flow-row-dense grid-cols-12 gap-3 ${hold || size ? "select-none" : ""}`} style={{ gridAutoRows: row }}>
          {shown.map((c, i) => (
            <Frame
              key={c.id}
              card={c}
              range={range}
              held={hold?.id === c.id || size?.id === c.id}
              first={i === 0}
              final={i === shown.length - 1}
              others={others}
              onHold={startMove(c.id)}
              onSize={startSize(c)}
              onMove={(by) => move(c.id, by)}
              onChange={(x) => one(c.id, x)}
              onRemove={() => change((all) => all.filter((x) => x.id !== c.id))}
              onCopy={(to) =>
                desk.change((all) => {
                  const target = all.dashboards.find((x) => x.id === (to ?? d.id));
                  target?.cards.splice(to ? target.cards.length : i + 1, 0, { ...structuredClone(c), id: fresh() });
                })
              }
              onSettings={() => setSetting(c.id)}
              onEnlarge={() => setLarge(c.id)}
            />
          ))}
        </div>
      ) : (
        <div className="az-card grid place-items-center gap-3 px-6 py-16 text-center">
          <LayoutDashboard size={28} aria-hidden className="text-soft" />
          <p className="text-soft">This dashboard is empty.</p>
          <Button look="main" onClick={() => setAdding(true)}>
            <Plus size={16} aria-hidden /> Add cards
          </Button>
        </div>
      )}
      <p role="status" className="sr-only">
        {said}
      </p>
      {adding && <AddCards cards={d.cards} onAdd={add} onClose={() => setAdding(false)} />}
      {set && <CardSettings card={set} onSave={(c) => one(set.id, c)} onClose={() => setSetting("")} />}
      {big && Big && (
        <Dialog title={titleOfCard(big)} wide onClose={() => setLarge("")}>
          <div className="-m-6 h-[68vh]">
            <Big card={{ ...big, width: 12, height: 7 }} range={range} />
          </div>
        </Dialog>
      )}
      {naming && <NameDashboard title={naming === "new" ? "New dashboard" : "Rename dashboard"} name={naming === "new" ? "" : d.name} onClose={() => setNaming("")} onSave={(name) => (naming === "new" ? create(name) : desk.change((all) => void Object.assign(all.dashboards.find((x) => x.id === d.id) ?? {}, { name })))} />}
      {leaving && (
        <Dialog title={leaving === "all" ? "Reset all dashboards" : `Delete ${d.name}`} onClose={() => setLeaving("")}>
          <p>{leaving === "all" ? `Your dashboards go, and ${brought.map((b) => b.name).join(", ")} come back as they were at first.` : "Its cards go with it. This cannot be undone."}</p>
          <div className="mt-4 flex justify-end gap-2">
            <Button onClick={() => setLeaving("")}>Cancel</Button>
            <Button
              look="danger"
              onClick={() => {
                setLeaving("");
                if (leaving === "all") desk.reset();
                else desk.change((all) => void all.dashboards.splice(all.dashboards.findIndex((x) => x.id === d.id), 1));
                void go("/");
              }}
            >
              {leaving === "all" ? "Reset" : "Delete"}
            </Button>
          </div>
        </Dialog>
      )}
    </>
  );
}
