import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, FileText, GripVertical, Heading as HeadingIcon, Image as ImageIcon, KeyRound, Link as LinkIcon, type LucideIcon, Minus, MousePointerClick, MoveDown, MoveUp, MoveVertical, Redo2, Ticket, Trash2, Type, Undo2, Upload } from "lucide-react";
import { type PointerEvent as Press, useEffect, useLayoutEffect, useRef, useState } from "react";
import { base, client, type Config, take, useAction, useDraft, useEdit, useRights } from "../api";
import { type Field, Input, type Item, PartOf } from "../form";
import { Lines } from "../lines";
import { Select } from "../picker";
import { type Block, type Box, contrast, copy, drop, forms, fresh, type Guest, isColor, type Kind, most, nearest, type Page, place, resize, resolve, seen, type Side, single, type Template, textOf, type Width, without, withBlocks, withText } from "../portalpage";
import { scope } from "../scope";
import { texts } from "../texts/guestpage";
import { bytes, Button, Choice, IconButton, Notice, PageHead, Panel } from "../ui";

const kinds: { type: Kind; label: string; icon: LucideIcon }[] = [
  { type: "heading", label: "Heading", icon: HeadingIcon },
  { type: "text", label: "Text box", icon: Type },
  { type: "image", label: "Image or logo", icon: ImageIcon },
  { type: "voucher", label: "Voucher login", icon: Ticket },
  { type: "user", label: "User login", icon: KeyRound },
  { type: "accept", label: "Accept button", icon: MousePointerClick },
  { type: "terms", label: "Terms of use", icon: FileText },
  { type: "link", label: "Link button", icon: LinkIcon },
  { type: "divider", label: "Divider", icon: Minus },
  { type: "space", label: "Spacer", icon: MoveVertical },
];
const kindOf = (type: Kind) => kinds.find((k) => k.type === type)!;

const templates: { value: Template; label: string }[] = [
  { value: "kuvryn-guard", label: "Kuvryn Guard" },
  { value: "minimal", label: "Minimal" },
  { value: "hospitality", label: "Hospitality" },
  { value: "event", label: "Event" },
];

const devices = { phone: { label: "Phone", width: 390, height: 760 }, tablet: { label: "Tablet", width: 820, height: 1000 }, desktop: { label: "Desktop", width: 1280, height: 800 } };
type Device = keyof typeof devices;
type View = "login" | "connected" | "error";

// ---- fields ----

function Color({ value, label, auto, onChange }: { value: unknown; label: string; /** What empty means, if it can be empty. */ auto?: boolean; onChange: (v: unknown) => void }) {
  return (
    <div className="flex min-w-0 gap-2">
      <input type="color" aria-label={`${label}: color picker`} className="field w-10! shrink-0 cursor-pointer p-1!" value={isColor(value) ? value.toLowerCase() : "#808080"} onChange={(e) => onChange(e.target.value)} />
      <input aria-label={label} className="field min-w-0 font-mono" value={(value as string) ?? ""} placeholder={auto ? "Automatic" : "#0b1220"} maxLength={7} onChange={(e) => onChange(e.target.value.trim() || undefined)} />
    </div>
  );
}

const color = (key: string, label: string, help: Field["help"], auto = false): Field => ({ key, label, help, type: "own", edit: (v, onChange) => <Color value={v} label={label} auto={auto} onChange={onChange} /> });

/** Makes a picture small enough for guests on a slow connection. WebP keeps transparent parts. */
async function shrink(file: File, largest: number): Promise<Blob> {
  const small = ["image/png", "image/jpeg", "image/webp"].includes(file.type) ? file : undefined;
  const picture = await createImageBitmap(file).catch(() => undefined);
  if (!picture) throw new Error(`The browser cannot read ${file.name}. Use a PNG, JPEG or WebP image.`);
  const scale = Math.min(1, largest / Math.max(picture.width, picture.height));
  const canvas = document.createElement("canvas");
  canvas.width = Math.max(1, Math.round(picture.width * scale));
  canvas.height = Math.max(1, Math.round(picture.height * scale));
  canvas.getContext("2d")!.drawImage(picture, 0, 0, canvas.width, canvas.height);
  const out = await new Promise<Blob | null>((done) => canvas.toBlob(done, "image/webp", 0.85));
  return small && scale === 1 && (!out || small.size <= out.size) ? small : (out ?? file);
}

function Picture({ value, label, none, largest, onChange }: { value: unknown; label: string; none: string; largest: number; onChange: (v: unknown) => void }) {
  const queries = useQueryClient();
  const all = useQuery({ queryKey: ["portal-images"], queryFn: () => take(client.GET("/captive-portal/images")) });
  const add = useAction(async (file: File) => {
    const body = await shrink(file, largest);
    return take(client.POST("/captive-portal/images", { params: { query: { name: file.name } }, body: body as unknown as string, bodySerializer: (b: unknown) => b as Blob, headers: { "Content-Type": "application/octet-stream" } }));
  });
  const remove = useAction((name: string) => take(client.DELETE("/captive-portal/images/{name}", { params: { path: { name } } })));
  const load = (file?: File) => file && add.mutateAsync(file).then((x) => (void queries.invalidateQueries({ queryKey: ["portal-images"] }), onChange(x.name)), () => {});
  const chosen = all.data?.find((x) => x.name === value);
  const problem = add.error ?? remove.error ?? all.error;
  return (
    <div className="space-y-2" onDragOver={(e) => e.preventDefault()} onDrop={(e) => (e.preventDefault(), void load(e.dataTransfer.files[0]))}>
      <Select label={label} value={(value as string) ?? ""} options={[{ value: "", label: none }, ...(all.data ?? []).map((x) => ({ value: x.name, label: x.name, note: bytes(x.size) })), ...(value && all.data && !chosen ? [{ value: value as string, label: `${value as string} (missing)` }] : [])]} onChange={(v) => onChange(v || undefined)} />
      <div className="flex gap-2">
        <label className="az-btn az-btn--secondary cursor-pointer focus-within:outline-2">
          <Upload size={16} aria-hidden /> {add.isPending ? "Uploading…" : "Upload"}
          <input type="file" aria-label={`Upload: ${label}`} accept="image/png,image/jpeg,image/webp,image/gif,image/avif" className="sr-only" disabled={add.isPending} onChange={(e) => {
            void load(e.target.files?.[0]);
            e.target.value = ""; // the same file can be chosen again
          }} />
        </label>
        {chosen && !chosen.used && (
          <IconButton label={`Delete ${chosen.name} from the firewall`} disabled={remove.isPending} onClick={() => remove.mutateAsync(chosen.name).then(() => (void queries.invalidateQueries({ queryKey: ["portal-images"] }), onChange(undefined)), () => {})}>
            <Trash2 size={16} />
          </IconButton>
        )}
      </div>
      {problem && <Notice tone="bad">{problem.message}</Notice>}
    </div>
  );
}

const picture = (key: string, label: string, help: Field["help"], none: string, largest: number): Field => ({ key, label, help, type: "own", edit: (v, onChange) => <Picture value={v} label={label} none={none} largest={largest} onChange={onChange} /> });

const pageFields: Field[] = [
  color("background", "Background color", texts.background),
  color("backgroundEnd", "Gradient color", texts.backgroundEnd),
  picture("backgroundImage", "Background image", texts.backgroundImage, "None", 1920),
  color("cardColor", "Card color", texts.cardColor),
  { key: "cardOpacity", label: "Card opacity (%)", type: "number", help: texts.cardOpacity },
  { key: "cardWidth", label: "Card width (px)", type: "number", help: texts.cardWidth },
  color("textColor", "Text color", texts.textColor, true),
  color("buttonColor", "Button color", texts.buttonColor),
  { key: "corners", label: "Corner radius (px)", type: "number", help: texts.corners },
  { key: "font", label: "Typeface", type: "choice", help: texts.font, options: () => [{ value: "sans", label: "Sans serif" }, { value: "serif", label: "Serif" }, { value: "rounded", label: "Rounded" }, { value: "mono", label: "Monospace" }] },
];

const of = (...types: Kind[]) => (i: Item) => types.includes(i.type as Kind);
const blockFields: Field[] = [
  { key: "text", label: "Text", type: "paragraphs", help: texts.text, show: of("text", "heading") },
  { key: "text", label: "Terms of use", type: "paragraphs", help: texts.terms, show: of("terms") },
  picture("image", "Image", texts.image, "Kuvryn Guard logo", 1000),
  { key: "label", label: "Input label", help: texts.label, show: of("voucher", "user") },
  { key: "passwordLabel", label: "Password label", placeholder: "Password", help: texts.passwordLabel, show: of("user") },
  { key: "button", label: "Button label", help: texts.button, show: of("voucher", "user", "accept", "link") },
  { key: "url", label: "URL", placeholder: "https://example.com", help: texts.url, show: of("link") },
  { key: "label", label: "Alternative text", help: texts.alt, show: of("image") },
  { key: "size", label: "Size", type: "choice", none: "Medium", options: () => [{ value: "small", label: "Small" }, { value: "large", label: "Large" }], show: of("text", "heading") },
  { key: "align", label: "Alignment", type: "choice", none: "Default", options: () => [{ value: "left", label: "Left" }, { value: "center", label: "Center" }, { value: "right", label: "Right" }], show: of("text", "heading", "image") },
  { key: "height", label: "Height (px)", type: "number", help: texts.height, show: of("image", "space") },
  { key: "width", label: "Width", type: "choice", number: true, none: "Full", help: texts.width, options: () => [{ value: "3", label: "1/4" }, { value: "4", label: "1/3" }, { value: "6", label: "1/2" }, { value: "8", label: "2/3" }, { value: "9", label: "3/4" }] },
  { ...color("color", "Color", texts.color, true), show: of("text", "heading", "voucher", "user", "accept", "link") },
  { key: "shown", label: "Visibility", type: "choice", none: "Always", help: texts.shown, options: () => [{ value: "before", label: "Before login" }, { value: "after", label: "After login" }], show: of("text", "heading", "image", "link", "divider", "space") },
].map((f) => (f.key === "image" ? { ...f, show: of("image") } : f)) as Field[];

const usual: Partial<Record<Kind, { label?: string; button?: string }>> = { voucher: { label: "Voucher code", button: "Connect with the code" }, user: { label: "Username", button: "Sign in" }, accept: { button: "Accept and connect" }, link: { button: "Link" } };

// ---- the canvas ----

type Dragged = { block: Block; /** It is not on the page yet. */ isNew: boolean; x: number; y: number };

/** Keeps what the firewall made in the frame, without loading the frame again. So nothing flickers. */
function useFrame(html: string | undefined, measure: () => void) {
  const frame = useRef<HTMLIFrameElement>(null);
  const [ready, setReady] = useState(false);
  useLayoutEffect(() => {
    const doc = frame.current?.contentDocument;
    if (!ready || !doc || html === undefined) return;
    const next = new DOMParser().parseFromString(html.replaceAll('"/image/', `"${base}/captive-portal/images/`), "text/html");
    doc.documentElement.lang = next.documentElement.lang;
    doc.head.replaceChildren(...next.head.childNodes);
    doc.body.replaceChildren(...next.body.childNodes);
    for (const i of doc.images) i.addEventListener("load", measure);
    measure();
  }, [html, ready]);
  return { frame, onLoad: () => setReady(true) };
}

function Canvas({ html, device, selected, blocks, dragged, locked, view, guest, onSelect, onDrag, onDrop, onResize, onText }: {
  html?: string;
  device: Device;
  selected?: string;
  blocks: Block[];
  dragged?: Dragged;
  /** Only look. */
  locked: boolean;
  view: View;
  guest: Guest;
  onSelect: (name?: string) => void;
  onDrag: (d?: Dragged) => void;
  onDrop: (d: Dragged, target: string | undefined, side: Side) => void;
  onResize: (name: string, part: number) => void;
  onText: (b: Block, text: string[]) => void;
}) {
  const pane = useRef<HTMLDivElement>(null);
  const over = useRef<HTMLDivElement>(null);
  const [room, setRoom] = useState(600);
  const [boxes, setBoxes] = useState<Box[]>([]);
  const [card, setCard] = useState({ w: 1, h: 0 });
  const [typing, setTyping] = useState<{ block: Block; text: string; style: React.CSSProperties } | null>(null);
  const { width, height } = devices[device];
  const scale = Math.min(1, (room - 32) / width);

  const measure = () => {
    const doc = frame.current?.contentDocument;
    const main = doc?.querySelector("main");
    if (!doc || !main) return;
    const m = main.getBoundingClientRect();
    setCard({ w: m.width, h: m.height });
    setBoxes([...doc.querySelectorAll<HTMLElement>("[data-block]")].map((e) => {
      const r = e.getBoundingClientRect();
      // Thin ones would be hard to take hold of.
      const more = Math.max(0, 20 - r.height) / 2;
      return { name: e.dataset.block!, x: r.x, y: r.y - more, w: r.width, h: r.height + more * 2, fixed: e.querySelector(".status") !== null };
    }));
  };
  const { frame, onLoad } = useFrame(html, measure);
  // The height of the frame follows the card, and the card stands in the middle of it.
  const tall = Math.max(height, card.h + 48);
  useLayoutEffect(measure, [device, tall]);
  useEffect(() => {
    const o = new ResizeObserver((all) => setRoom(all[0]!.contentRect.width));
    o.observe(pane.current!);
    return () => o.disconnect();
  }, []);
  useEffect(() => {
    if (!selected) return;
    const b = boxes.find((x) => x.name === selected);
    const p = pane.current;
    if (b && p && !dragged && (b.y * scale < p.scrollTop || (b.y + b.h) * scale > p.scrollTop + p.clientHeight)) p.scrollTo({ top: Math.max(0, b.y * scale - 40) });
  }, [selected]);

  const at = (x: number, y: number) => {
    const r = over.current!.getBoundingClientRect();
    return { x: (x - r.x) / scale, y: (y - r.y) / scale };
  };
  const inside = (d: Dragged) => {
    const r = pane.current!.getBoundingClientRect();
    return d.x >= r.x && d.x <= r.right && d.y >= r.y && d.y <= r.bottom;
  };
  const spot = dragged && over.current && inside(dragged) ? drop(boxes, at(dragged.x, dragged.y).x, at(dragged.x, dragged.y).y, device === "phone") : undefined;
  const lands = spot && spot.box.name !== dragged!.block.name ? spot : undefined;

  // Dragging goes on outside of the canvas, so it is followed on the whole page.
  const now = useRef({ dragged, lands, onDrag, onDrop });
  now.current = { dragged, lands, onDrag, onDrop };
  const dragging = dragged !== undefined;
  useEffect(() => {
    if (!dragging) return;
    const move = (e: PointerEvent) => {
      const { dragged: d, onDrag: go } = now.current;
      const r = pane.current!.getBoundingClientRect();
      if (e.clientY < r.y + 40) pane.current!.scrollBy(0, -12);
      if (e.clientY > r.bottom - 40) pane.current!.scrollBy(0, 12);
      if (d) go({ ...d, x: e.clientX, y: e.clientY });
    };
    const up = () => {
      const { dragged: d, lands: l, onDrag: go, onDrop: done } = now.current;
      go(undefined);
      if (d && inside(d) && (l || boxes.length === 0)) done(d, l?.box.name, l?.side ?? "below");
    };
    const stop = (e: KeyboardEvent) => e.key === "Escape" && now.current.onDrag(undefined);
    const cancel = () => now.current.onDrag(undefined);
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
    window.addEventListener("pointercancel", cancel);
    window.addEventListener("keydown", stop);
    return () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
      window.removeEventListener("pointercancel", cancel);
      window.removeEventListener("keydown", stop);
    };
  }, [dragging, boxes.length]);

  /** Takes hold once the pointer has moved a little, so that a click only selects. */
  const grab = (e: Press, block: Block) => {
    if (e.button !== 0) return;
    const { clientX: x, clientY: y } = e;
    const move = (m: PointerEvent) => {
      if (Math.hypot(m.clientX - x, m.clientY - y) < 5) return;
      end();
      onDrag({ block, isNew: false, x: m.clientX, y: m.clientY });
    };
    const end = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", end);
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", end);
  };
  const stretch = (e: Press, b: Box) => {
    e.stopPropagation();
    e.preventDefault();
    const inner = card.w - 56 + 16; // without its padding, and with one gap
    const move = (m: PointerEvent) => onResize(b.name, (at(m.clientX, 0).x - b.x + 16) / inner);
    const end = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", end);
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", end);
  };
  const write = (block: Block) => {
    if (locked || !["text", "heading", "terms"].includes(block.type)) return;
    const e = frame.current!.contentDocument!.querySelector(`[data-block="${CSS.escape(block.name)}"] :is(h1, p, .empty)`);
    const s = e && frame.current!.contentWindow!.getComputedStyle(e);
    const main = frame.current!.contentWindow!.getComputedStyle(frame.current!.contentDocument!.body);
    if (!s) return;
    setTyping({ block, text: textOf(guest, block).join("\n"), style: { font: s.font, fontSize: parseFloat(s.fontSize) * scale, lineHeight: `${parseFloat(s.lineHeight) * scale}px`, letterSpacing: "normal", textAlign: s.textAlign as "left", color: s.color, backgroundColor: main.backgroundColor } });
  };
  const finish = (keep: boolean) => {
    if (typing && keep && typing.text !== textOf(guest, typing.block).join("\n")) onText(typing.block, typing.text.split("\n").map((t) => t.trim()).filter(Boolean));
    setTyping(null);
  };
  const box = (b: Box, grow = 0) => ({ left: b.x * scale - grow, top: b.y * scale - grow, width: b.w * scale + grow * 2, height: b.h * scale + grow * 2 });
  const line = lands && (lands.side === "left" || lands.side === "right"
    ? { left: (lands.side === "left" ? lands.box.x - 8 : lands.box.x + lands.box.w + 8) * scale - 2, top: lands.box.y * scale, width: 4, height: lands.box.h * scale }
    : { left: lands.box.x * scale, top: (lands.side === "above" ? lands.box.y - 9 : lands.box.y + lands.box.h + 9) * scale - 2, width: lands.box.w * scale, height: 4 });

  return (
    <div ref={pane} data-canvas className="relative min-h-0 overflow-auto bg-page" onPointerDown={(e) => e.target === e.currentTarget && onSelect()}>
      <div className="relative mx-auto my-4 overflow-hidden rounded-lg border border-line-strong shadow-lg" style={{ width: width * scale, height: tall * scale }}>
        {/* Without scripts. What is in it cannot be used, because the canvas lies on top of it. */}
        <iframe ref={frame} title="Login page" tabIndex={-1} sandbox="allow-same-origin" srcDoc="<!doctype html><html><head></head><body></body></html>" onLoad={onLoad} className="absolute top-0 left-0 origin-top-left border-0" style={{ width, height: tall, transform: `scale(${scale})` }} />
        <div ref={over} className="absolute inset-0 select-none" onPointerDown={(e) => e.target === e.currentTarget && onSelect()}>
          {!locked && boxes.map((b) => {
            const block = blocks.find((x) => x.name === b.name);
            if (b.fixed || !block) return null;
            const on = b.name === selected;
            return (
              <div
                key={b.name}
                role="button"
                tabIndex={0}
                aria-label={`${kindOf(block.type).label}: ${b.name}`}
                aria-pressed={on}
                className={`absolute cursor-grab rounded-sm outline-offset-2 ${on ? "touch-none outline-2 outline-[#2f8cff]" : "outline-[#2f8cff]/60 hover:outline-2 hover:outline-dashed focus-visible:outline-2"} ${dragged?.block.name === b.name ? "opacity-40" : ""}`}
                style={box(b, 3)}
                onPointerDown={(e) => {
                  onSelect(b.name);
                  grab(e, block);
                }}
                onFocus={(e) => e.target === e.currentTarget && e.currentTarget.matches(":focus-visible") && onSelect(b.name)}
                onDoubleClick={() => write(block)}
              >
                {on && (
                  <span className="pointer-events-none absolute -top-[22px] left-0 flex items-center gap-1 rounded-sm bg-[#1668cf] px-1.5 py-0.5 text-xs whitespace-nowrap text-white">
                    <GripVertical size={11} aria-hidden /> {kindOf(block.type).label}
                  </span>
                )}
                {on && device !== "phone" && <span data-stretch title="Drag to change the width" className="absolute top-1/2 -right-2 h-7 w-3 -translate-y-1/2 cursor-ew-resize touch-none rounded-sm border border-white bg-[#1668cf]" onPointerDown={(e) => stretch(e, b)} />}
              </div>
            );
          })}
          {line && <div data-line className="pointer-events-none absolute rounded-full bg-[#2f8cff]" style={line} />}
          {typing && (() => {
            const b = boxes.find((x) => x.name === typing.block.name);
            return b && (
              <textarea
                autoFocus
                aria-label={`Text of ${typing.block.name}`}
                className="absolute resize-none overflow-auto rounded-sm p-0 outline-2 outline-[#2f8cff]"
                style={{ ...typing.style, ...box(b, 3), minHeight: 40, padding: 3 }}
                value={typing.text}
                onFocus={(e) => e.target.select()}
                onChange={(e) => setTyping({ ...typing, text: e.target.value })}
                onBlur={() => finish(true)}
                onKeyDown={(e) => {
                  e.stopPropagation();
                  if (e.key === "Escape") finish(false);
                  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) finish(true);
                }}
              />
            );
          })()}
        </div>
      </div>
      {view === "login" && html === undefined && <p className="absolute inset-x-0 top-10 text-center text-soft">Loading…</p>}
    </div>
  );
}

// ---- the page ----

type Work = { past: Guest[]; now: Guest; next: Guest[]; /** The change that the next one of the same kind joins, such as typing. */ of?: string };
/** Kept while another page is open. Another firewall loads the program again. */
let kept: Work | null = null;

const ours = (g: Guest): Guest => ({ title: g.title, welcome: g.welcome, terms: g.terms, methods: g.methods, page: g.page });

function useWork(saved: Guest) {
  const [work, set] = useState<Work | null>(kept);
  const keep = (w: Work | null) => set((kept = w));
  const last = useRef(0);
  return {
    guest: work?.now ?? saved,
    changed: work !== null,
    change(next: Guest, of?: string) {
      const joins = of !== undefined && of === work?.of && Date.now() - last.current < 1500;
      last.current = Date.now();
      keep({ past: joins ? work!.past : [...(work?.past ?? []), work?.now ?? saved].slice(-100), now: next, next: [], of });
    },
    undo: work?.past.length ? () => keep({ past: work.past.slice(0, -1), now: work.past.at(-1)!, next: [work.now, ...work.next] }) : undefined,
    redo: work?.next.length ? () => keep({ past: [...work.past, work.now], now: work.next[0]!, next: work.next.slice(1) }) : undefined,
    done: () => keep(null),
  };
}

/** The page as the firewall makes it from settings that are not saved. Keeps the last one while the next is made. */
function usePreview(settings: Guest, view: View, editing: boolean) {
  const [html, setHtml] = useState<string>();
  const [error, setError] = useState<Error>();
  const body = JSON.stringify({ settings, view, editing });
  const first = useRef(true);
  useEffect(() => {
    let over = false;
    const t = setTimeout(() => {
      first.current = false;
      take(client.POST("/captive-portal/preview", { body: JSON.parse(body) })).then(
        (p) => over || (setHtml(p.html), setError(undefined)),
        (e: Error) => over || setError(e),
      );
    }, first.current ? 0 : 60);
    return () => {
      over = true;
      clearTimeout(t);
    };
  }, [body]);
  return { html, error };
}

function Fields({ fields, item, config, onChange }: { fields: Field[]; item: Item; config: Config; onChange: (key: string, v: unknown) => void }) {
  const shown = fields.filter((f) => f.show?.(item) ?? true);
  return (
    <PartOf value="">
      <Lines fields={shown} grid="grid grid-cols-2 gap-x-3 gap-y-3 *:min-w-0">
        {(f) => (
          <div key={f.key + f.label} className={f.type === "number" || (f.type === "choice" && f.key !== "template") ? "" : "col-span-full"}>
            <Input field={f} item={item} config={config} onChange={(v) => onChange(f.key, v)} />
          </div>
        )}
      </Lines>
    </PartOf>
  );
}

export function GuestPage() {
  const draft = useDraft();
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  return <Designer config={draft.data.config} problems={draft.data.problems.filter((p) => p.path[0] === "guestAccess" && ["page", "title", "welcome", "terms"].includes(p.path[1] ?? "")).map((p) => `${p.path.slice(p.path[1] === "page" ? 2 : 1).join(" ")}: ${p.message}`)} />;
}

function Designer({ config, problems }: { config: Config; problems: string[] }) {
  const edit = useEdit();
  const { operate } = useRights();
  const { guest, changed, change, undo, redo, done } = useWork(ours(config.guestAccess ?? {}));
  const [device, setDevice] = useState<Device>("phone");
  const [view, setView] = useState<View>("login");
  const [looking, setLooking] = useState(false);
  const [selected, setSelected] = useState<string>();
  const [dragged, setDragged] = useState<Dragged>();
  const preview = usePreview({ ...guest, hours: config.guestAccess?.hours, destination: config.guestAccess?.destination }, view, !looking);
  const page = resolve(guest);
  const { blocks } = page;
  const see = seen(view === "connected");
  const block = blocks.find((b) => b.name === selected);
  const locked = looking || !operate;
  const ways = blocks.filter((b) => forms[b.type]).length;
  const put = (next: Block[], of?: string) => change(withBlocks(guest, next), of);
  const canDelete = (b: Block) => !forms[b.type] || ways > 1;
  const remove = (b: Block) => {
    if (!canDelete(b)) return;
    const next = without(blocks, b.name, see);
    // Terms that are not shown could not be accepted.
    change({ ...withBlocks(guest, next), ...(b.type === "terms" && { terms: undefined }) });
    setSelected(undefined);
  };
  const shift = (b: Block, by: -1 | 1) => {
    const shown = blocks.filter(see);
    const next = shown[shown.findIndex((x) => x.name === b.name) + by];
    if (next) put(place(blocks, b, next.name, by < 0 ? "above" : "below", see));
  };
  const add = (type: Kind, target?: string, side: Side = "below") => {
    const b = { ...fresh(blocks, type), ...(view === "connected" && !single.includes(type) && { shown: "after" as const }) };
    const end = target ?? block?.name ?? blocks.filter(see).at(-1)?.name;
    if (type === "terms" && !guest.terms?.length) change({ ...withBlocks(guest, place(blocks, b, end, side, see)), terms: ["Use this network fairly and lawfully."] });
    else put(place(blocks, b, end, side, see));
    setSelected(b.name);
  };
  const duplicate = (b: Block) => {
    const c = copy(blocks, b);
    put(place(blocks, c, b.name, "below", see));
    setSelected(c.name);
  };
  const setPage = (key: string, v: unknown) => change({ ...guest, page: { ...guest.page, [key]: v === "" ? undefined : v } as Page }, `page ${key}`);
  const setBlock = (b: Block, key: string, v: unknown) => {
    const of = `${b.name} ${key}`;
    if (key === "text") return change(withText(guest, b, (v as string[] | undefined) ?? []), of);
    if (key === "width") return put(resize(blocks, b.name, (v as Width | undefined) ?? 12, see));
    const own = key === "label" ? { text: v ? [v as string] : undefined } : { [key]: v === "" ? undefined : v };
    put(blocks.map((x) => (x.name === b.name ? { ...x, ...own } : x)), of);
  };
  const save = () =>
    edit.mutateAsync((c) => {
      const tidy = { ...guest, terms: guest.terms?.map((t) => t.trim()).filter(Boolean), page: guest.page && { ...guest.page, blocks: guest.page.blocks?.map((b) => ({ ...b, text: b.text?.filter((t) => t.trim()) })) } };
      c.guestAccess = JSON.parse(JSON.stringify({ ...c.guestAccess, ...tidy }));
    }).then(done, () => {});

  const pale = [
    isColor(page.textColor) && isColor(page.cardColor) && (page.cardOpacity ?? 100) > 50 && contrast(page.textColor, page.cardColor) < 4.5 && "The contrast between text color and card color is below 4.5:1 (WCAG AA). Labels and inputs use a readable color.",
    isColor(page.buttonColor) && isColor(page.cardColor) && (page.cardOpacity ?? 100) > 50 && contrast(page.buttonColor, page.cardColor) < 1.5 && "The button color is nearly the card color. Buttons get an outline.",
  ].filter((x): x is string => Boolean(x));

  /** From a click or the keyboard it goes to the end. Dragging it says where. */
  const pull = (e: Press, type: Kind) => {
    if (e.button !== 0) return;
    const { clientX: x, clientY: y } = e;
    const move = (m: PointerEvent) => {
      if (Math.hypot(m.clientX - x, m.clientY - y) < 5) return;
      end();
      setDragged({ block: fresh(blocks, type), isNew: true, x: m.clientX, y: m.clientY });
    };
    const end = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", end);
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", end);
  };

  return (
    <div
      onKeyDown={(e) => {
        if (locked || (e.target as HTMLElement).closest("input, textarea, dialog, [popover]")) return;
        const key = e.key.toLowerCase();
        const act = (f?: () => void) => f && (e.preventDefault(), f());
        if ((e.ctrlKey || e.metaKey) && key === "z") act(e.shiftKey ? redo : undo);
        else if ((e.ctrlKey || e.metaKey) && key === "y") act(redo);
        else if (e.ctrlKey || e.metaKey || e.altKey || !block || !(e.target as HTMLElement).closest("[data-canvas]")) return;
        else if (key === "delete" || key === "backspace") act(() => remove(block));
        else if (key === "arrowup") act(() => shift(block, -1));
        else if (key === "arrowdown") act(() => shift(block, 1));
        else if (key === "escape") act(() => setSelected(undefined));
      }}
    >
      <PageHead title="Login page" about={texts.page} />
      <Panel
        title="Login page"
        hush
        part="guestAccess"
      >
        <div className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-2">
          <Choice label="Mode" value={looking ? "preview" : "edit"} options={[{ value: "edit", label: "Edit" }, { value: "preview", label: "Preview" }]} onChange={(v) => setLooking(v === "preview")} />
          <Choice label="Device" value={device} options={(Object.keys(devices) as Device[]).map((value) => ({ value, label: devices[value].label }))} onChange={setDevice} />
          <Choice label="State" value={view} options={[{ value: "login", label: "Before login" }, { value: "error", label: "Login failed" }, { value: "connected", label: "After login" }]} onChange={(v) => (setView(v), setSelected(undefined))} />
          <span className="ml-auto flex flex-wrap items-center gap-2">
            <IconButton label="Undo" disabled={!undo || locked} onClick={undo}><Undo2 size={16} /></IconButton>
            <IconButton label="Redo" disabled={!redo || locked} onClick={redo}><Redo2 size={16} /></IconButton>
            <Button disabled={!operate || !guest.page} onClick={() => (change({ ...guest, page: undefined }), setSelected(undefined))}>Reset to default</Button>
            {changed && <Button onClick={() => (done(), setSelected(undefined))}>Discard</Button>}
            <Button look="main" disabled={!changed || !operate || edit.isPending} onClick={() => void save()}>Save to draft</Button>
          </span>
        </div>
        {(edit.error || preview.error || (problems.length > 0 && !changed) || pale.length > 0) && (
          <div className="space-y-2 border-b border-line px-4 py-2">
            {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
            {preview.error && <Notice tone="bad">{preview.error.message}</Notice>}
            {!changed && problems.map((p) => <Notice key={p} tone="bad">{p}</Notice>)}
            {pale.map((p) => <Notice key={p} tone="warn">{p}</Notice>)}
          </div>
        )}
        <div className="grid lg:h-[max(520px,calc(100dvh-var(--bar)-184px))] lg:grid-cols-[168px_minmax(0,1fr)_304px] lg:grid-rows-[minmax(0,1fr)]">
          <div className="min-h-0 overflow-auto border-line p-3 max-lg:border-b lg:border-r" aria-label="Components" role="group">
            <h3 className="mb-2 text-sm font-medium text-ink-2">Components</h3>
            <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3 lg:grid-cols-1">
              {kinds.map(({ type, label, icon: Icon }) => {
                const there = single.includes(type) && blocks.some((b) => b.type === type);
                return (
                  <button
                    key={type}
                    type="button"
                    disabled={locked || there || blocks.length >= most || (view === "connected" && single.includes(type))}
                    title={there ? "Already on the page" : undefined}
                    className="az-btn az-btn--secondary w-full touch-none justify-start! not-disabled:cursor-grab!"
                    onPointerDown={(e) => pull(e, type)}
                    onClick={() => dragged || add(type)}
                  >
                    <Icon size={15} aria-hidden /> {label}
                  </button>
                );
              })}
            </div>
          </div>
          <Canvas
            html={preview.html}
            device={device}
            selected={selected}
            blocks={blocks}
            dragged={dragged}
            locked={locked}
            view={view}
            guest={guest}
            onSelect={setSelected}
            onDrag={setDragged}
            onDrop={(d, target, side) => {
              if (d.isNew) return add(d.block.type, target, side);
              put(place(blocks, d.block, target, side, see));
              setSelected(d.block.name);
            }}
            onResize={(name, part) => {
              const width = nearest(part);
              if (width !== (blocks.find((b) => b.name === name)?.width ?? 12)) put(resize(blocks, name, width, see), `${name} width`);
            }}
            onText={(b, text) => change(withText(guest, b, text))}
          />
          <div className="min-h-0 overflow-auto border-line p-3 max-lg:border-t lg:border-l" aria-label="Properties" role="group">
            <fieldset disabled={locked} className="min-w-0 space-y-3">
              {block ? (
                <>
                  <div className="flex items-center justify-between gap-1">
                    <h3 className="font-medium">{kindOf(block.type).label}</h3>
                    <span className="compact flex gap-0.5">
                      <IconButton label="Move up" onClick={() => shift(block, -1)}><MoveUp size={14} /></IconButton>
                      <IconButton label="Move down" onClick={() => shift(block, 1)}><MoveDown size={14} /></IconButton>
                      {!single.includes(block.type) && <IconButton label="Duplicate" disabled={blocks.length >= most} onClick={() => duplicate(block)}><Copy size={14} /></IconButton>}
                      <IconButton label={canDelete(block) ? "Delete" : "Guests need at least one way to sign in"} disabled={!canDelete(block)} onClick={() => remove(block)}><Trash2 size={14} /></IconButton>
                    </span>
                  </div>
                  <Fields
                    key={block.name}
                    config={config}
                    fields={blockFields.map((f) => ({ ...f, placeholder: f.placeholder ?? (f.key === "height" ? (block.type === "image" ? "96" : "24") : usual[block.type]?.[f.key as "button"]) }))}
                    item={{ ...block, text: textOf(guest, block), label: block.text?.[0] }}
                    onChange={(key, v) => setBlock(block, key, v)}
                  />
                  <Button onClick={() => setSelected(undefined)}>Page settings</Button>
                </>
              ) : (
                <>
                  <h3 className="font-medium">Page</h3>
                  <Fields
                    config={config}
                    fields={[{ key: "template", label: "Template", type: "choice", help: texts.template, options: () => templates }, ...pageFields]}
                    item={{ ...page, template: guest.page?.template ?? "kuvryn-guard" }}
                    onChange={(key, v) => (key === "template" ? change({ ...guest, page: { template: v as Template } }) : setPage(key, v))}
                  />
                </>
              )}
            </fieldset>
          </div>
        </div>
      </Panel>
      {dragged && (
        <div aria-hidden className="pointer-events-none fixed z-50 rounded-md bg-[#1668cf] px-2.5 py-1.5 text-sm text-white shadow-lg" style={{ left: dragged.x + 12, top: dragged.y + 12 }}>
          {kindOf(dragged.block.type).label}
        </div>
      )}
      {scope.kind === "shared" && <p className="mt-3 text-sm text-soft">Uploaded images stay on this firewall. Upload them on each managed firewall as well.</p>}
    </div>
  );
}
