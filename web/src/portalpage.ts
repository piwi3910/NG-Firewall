import templates from "../../internal/model/guest-templates.json" with { type: "json" };
import type { components } from "./schema";

type Schemas = components["schemas"];
export type Guest = Schemas["GuestAccess"];
export type Page = Schemas["GuestPage"];
export type Block = Schemas["GuestBlock"];
export type Kind = Block["type"];
export type Method = NonNullable<Guest["methods"]>[number];
export type Template = NonNullable<Page["template"]>;

/** Which method each form is for. */
export const forms: Partial<Record<Kind, Method>> = { voucher: "voucher", user: "user", accept: "terms" };
/** The page has at most one of each of these. */
export const single: Kind[] = ["terms", "voucher", "user", "accept"];
export const widths = [3, 4, 6, 8, 9, 12] as const;
export type Width = (typeof widths)[number];
export const most = 40;

const name = (blocks: Block[], wish: string) => {
  let out = wish;
  for (let n = 2; blocks.some((b) => b.name === out); n++) out = `${wish}-${n}`;
  return out;
};

/** What the page looks like, with the template filled in. The same as GuestPage in internal/model/guestpage.go. */
export function resolve(g: Guest): Page & { blocks: Block[] } {
  const base = templates[g.page?.template ?? "kuvryn-guard"] as Page;
  const own = Object.fromEntries(Object.entries(g.page ?? {}).filter(([k, v]) => v !== undefined && (k !== "blocks" || (v as Block[]).length > 0)));
  const page: Page = { ...base, ...own };
  const methods = g.methods ?? [];
  const blocks = (page.blocks ?? []).filter((b) => !forms[b.type] || methods.includes(forms[b.type]!));
  for (const type of ["voucher", "user", "accept"] as const) if (methods.includes(forms[type]!) && !blocks.some((b) => b.type === type)) blocks.push({ name: name(blocks, type), type });
  if (g.terms?.length && !blocks.some((b) => b.type === "terms")) blocks.splice(Math.max(0, blocks.findIndex((b) => forms[b.type])), 0, { name: name(blocks, "terms"), type: "terms" });
  return { ...page, blocks };
}

/** Whether a block is on the page before or after signing in. */
export const seen = (after: boolean) => (b: Block) => (b.shown ? (b.shown === "after") === after : !after || !(forms[b.type] || b.type === "terms"));

/** The blocks next to each other, line by line. */
function lines(blocks: Block[]) {
  const out: Block[][] = [];
  let left = 0;
  for (const b of blocks) {
    const w = b.width ?? 12;
    if (w > left) {
      out.push([]);
      left = 12;
    }
    out.at(-1)!.push(b);
    left -= w;
  }
  return out;
}

const wide = (b: Block, width: number): Block => ({ ...b, width: width === 12 ? undefined : (width as Width) });
const swap = (blocks: Block[], news: Block[]) => blocks.map((b) => news.find((n) => n.name === b.name) ?? b);

/** Takes a block out. What stood next to it fills its line. */
export function without(blocks: Block[], gone: string, see: (b: Block) => boolean): Block[] {
  const line = lines(blocks.filter(see)).find((l) => l.some((b) => b.name === gone)) ?? [];
  const rest = line.filter((b) => b.name !== gone);
  const full = line.reduce((n, b) => n + (b.width ?? 12), 0) === 12;
  return swap(blocks, full ? rest.map((b) => wide(b, 12 / rest.length)) : []).filter((b) => b.name !== gone);
}

export type Side = "above" | "below" | "left" | "right";

/** Puts a block, new or not, next to another. Blocks that share a line share its width. */
export function place(blocks: Block[], block: Block, target: string | undefined, side: Side, see: (b: Block) => boolean): Block[] {
  if (target === block.name) return blocks;
  const before = lines(blocks.filter(see)).find((l) => l.some((b) => b.name === target));
  const beside = side === "left" || side === "right";
  const put = (list: Block[], b: Block, next: string, after: boolean) => {
    const at = list.findIndex((x) => x.name === next) + Number(after);
    return [...list.slice(0, at), b, ...list.slice(at)];
  };
  // Another order within a line keeps the widths.
  if (beside && before?.some((b) => b.name === block.name)) return put(blocks.filter((b) => b.name !== block.name), block, target!, side === "right");
  const rest = without(blocks, block.name, see);
  const line = lines(rest.filter(see)).find((l) => l.some((b) => b.name === target));
  if (!target || !line) return [...rest, wide(block, 12)];
  if (!beside || line.length >= 4) {
    const after = side === "below" || side === "right";
    return put(rest, wide(block, 12), (after ? line.at(-1)! : line[0]!).name, after);
  }
  const each = 12 / (line.length + 1);
  return put(swap(rest, line.map((b) => wide(b, each))), wide(block, each), target, side === "right");
}

/** Changes the width of a block. The one other block in its line gets the rest. */
export function resize(blocks: Block[], of: string, width: Width, see: (b: Block) => boolean): Block[] {
  const line = lines(blocks.filter(see)).find((l) => l.some((b) => b.name === of)) ?? [];
  const other = line.length === 2 && width < 12 ? line.find((b) => b.name !== of) : undefined;
  return blocks.map((b) => (b.name === of ? wide(b, width) : b === other ? wide(b, 12 - width) : b));
}

/** The width that is the closest to a part of the card, for what can be made wider by dragging. */
export const nearest = (part: number): Width => widths.reduce((a, b) => (Math.abs(b / 12 - part) < Math.abs(a / 12 - part) ? b : a));

export type Box = { name: string; x: number; y: number; w: number; h: number; fixed?: boolean };

/** Where a block lands that is dropped at a point. On a phone nothing stands next to each other. */
export function drop(boxes: Box[], x: number, y: number, phone: boolean): { box: Box; side: Side } | undefined {
  const away = (b: Box) => Math.hypot(Math.max(b.x - x, 0, x - b.x - b.w), Math.max(b.y - y, 0, y - b.y - b.h));
  const box = boxes.reduce<Box | undefined>((a, b) => (!a || away(b) < away(a) ? b : a), undefined);
  if (!box) return undefined;
  const part = (x - box.x) / box.w;
  const level = y >= box.y && y <= box.y + box.h;
  const side = !phone && !box.fixed && level && part < 0.2 ? "left" : !phone && !box.fixed && level && part > 0.8 ? "right" : y < box.y + box.h / 2 ? "above" : "below";
  return { box, side };
}

/** A block of a kind, with a name that is free. Names must fit the configuration file. */
export const fresh = (blocks: Block[], type: Kind): Block => ({
  name: name(blocks, type),
  type,
  ...(type === "text" && { text: ["Your text"] }),
  ...(type === "heading" && { text: ["Heading"] }),
});

/** A copy that can stand on the same page. */
export const copy = (blocks: Block[], b: Block): Block => ({ ...b, uuid: undefined, name: name(blocks, b.type) });

/** Adds a block or moves it, and turns on the method that a form is for. */
export const withBlocks = (g: Guest, blocks: Block[]): Guest => {
  const need = blocks.flatMap((b) => forms[b.type] ?? []);
  const methods = [...(g.methods ?? []).filter((m) => need.includes(m)), ...need.filter((m) => !g.methods?.includes(m))];
  return { ...g, methods, page: { ...g.page, blocks } };
};

/** What a block says. The heading and the text without words of their own show the title and the welcome text. */
export const textOf = (g: Guest, b: Block): string[] =>
  b.type === "terms" ? (g.terms ?? []) : b.text?.length ? b.text : b.type === "heading" ? [g.title || "Guest Wi-Fi"] : b.type === "text" && g.welcome ? [g.welcome] : [];

/** Changes that, in the place where it comes from. */
export function withText(g: Guest, b: Block, text: string[]): Guest {
  if (b.type === "terms") return { ...g, terms: text.length ? text : undefined };
  if (!b.text?.length && text.length < 2) {
    if (b.type === "heading") return { ...g, title: text[0] || undefined };
    if (b.type === "text") return { ...g, welcome: text[0] || undefined };
  }
  return withBlocks(g, resolve(g).blocks.map((x) => (x.name === b.name ? { ...x, text: text.length ? text : undefined } : x)));
}

const light = (c: string) => [0.2126, 0.7152, 0.0722].reduce((sum, part, i) => {
  const x = parseInt(c.slice(1 + i * 2, 3 + i * 2), 16) / 255;
  return sum + part * (x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4);
}, 0.05);

/** Contrast of two colours as WCAG has it, from 1 to 21. */
export const contrast = (a: string, b: string) => Math.max(light(a), light(b)) / Math.min(light(a), light(b));
export const isColor = (c: unknown): c is string => typeof c === "string" && /^#[0-9a-f]{6}$/i.test(c);
