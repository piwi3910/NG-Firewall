import { type RefObject, useLayoutEffect, useRef } from "react";

/** Where a sheet lies in its window: its top left corner in pixels, and how large it is drawn. */
export type Place = { x: number; y: number; zoom: number };
export type Size = { width: number; height: number };
type Point = { x: number; y: number };

const least = 0.25;
const most = 2;
const edge = 16;
/** So much of the sheet stays in sight, or nobody finds it again. */
const grip = 120;

const between = (n: number, a: number, b: number) => Math.min(Math.max(n, Math.min(a, b)), Math.max(a, b));

/** Draws it larger or smaller, with the point under the pointer staying there. */
export function zoomed(p: Place, at: Point, by: number): Place {
  const zoom = between(p.zoom * by, Math.min(least, p.zoom), most);
  const real = zoom / p.zoom;
  return { x: at.x - (at.x - p.x) * real, y: at.y - (at.y - p.y) * real, zoom };
}

/** Keeps a part of the sheet in the window. */
export const held = (p: Place, sheet: Size, view: Size): Place => ({
  x: between(p.x, grip - sheet.width * p.zoom, view.width - grip),
  y: between(p.y, grip - sheet.height * p.zoom, view.height - grip),
  zoom: p.zoom,
});

/** Moves it as a scroll bar would: up to its edges. A sheet that somebody dragged further away is not pulled back. */
export function scrolled(p: Place, dx: number, dy: number, sheet: Size, view: Size): Place {
  const go = (now: number, d: number, long: number, room: number) => {
    const end = Math.min(edge, room - long - edge);
    return d < 0 ? Math.max(now + d, Math.min(now, end)) : Math.min(now + d, Math.max(now, edge));
  };
  return { x: go(p.x, -dx, sheet.width * p.zoom, view.width), y: go(p.y, -dy, sheet.height * p.zoom, view.height), zoom: p.zoom };
}

/** All of it in the window, in the middle. */
export function fitted(sheet: Size, view: Size): Place {
  const zoom = between(Math.min((view.width - 2 * edge) / sheet.width, (view.height - 2 * edge) / sheet.height), 0.05, 1);
  return { x: (view.width - sheet.width * zoom) / 2, y: (view.height - sheet.height * zoom) / 2, zoom };
}

/** How it lies at first: all of it, unless it would be too small to read. Then it begins at the left, with `middle` in the middle. */
export function begun(sheet: Size, view: Size, middle: number): Place {
  const all = fitted(sheet, view);
  const zoom = Math.max(all.zoom, 0.8);
  const fits = (long: number, room: number) => long * zoom + 2 * edge <= room + 1;
  return {
    x: fits(sheet.width, view.width) ? (view.width - sheet.width * zoom) / 2 : edge,
    y: fits(sheet.height, view.height) ? (view.height - sheet.height * zoom) / 2 : between(view.height / 2 - middle * zoom, edge, view.height - sheet.height * zoom - edge),
    zoom,
  };
}

/** A wheel with notches moves in steps of 120, a trackpad begins gently. */
export const notched = (e: { deltaX: number; deltaMode: number; wheelDeltaY?: number }) => e.deltaX === 0 && (e.deltaMode !== 0 || (Boolean(e.wheelDeltaY) && e.wheelDeltaY! % 120 === 0));

export type Layout = {
  size: Size;
  /** The height that is in the middle at first. */
  middle: number;
  /** With another value, it begins again. */
  fresh: string;
  /** Where everything is on the sheet. */
  places: Map<string, [x: number, y: number]>;
  /** What somebody chose last. It stays where it is in the window when the sheet makes room around it. */
  turn: { key: string; card?: HTMLElement };
};

/**
 * Lets people move a sheet in its window: drag it from anywhere, also from a button on it, without pressing that button. A mouse wheel or a
 * pinch makes it larger or smaller, two fingers on a trackpad move it. The place is written to the element itself and not kept in React, so
 * that a large map follows the hand.
 */
export function usePan(window_: RefObject<HTMLElement | null>, sheet: RefObject<HTMLElement | null>, view: Size, layout: Layout) {
  const { size, middle, fresh } = layout;
  const now = useRef<Place>({ x: edge, y: edge, zoom: 1 });
  const moved = useRef(false);
  const known = useRef({ view, ...layout });
  const put = (p: Place) => {
    now.current = p;
    if (sheet.current) sheet.current.style.transform = `translate(${Math.round(p.x)}px, ${Math.round(p.y)}px) scale(${p.zoom})`;
  };
  const move = (p: Place) => {
    moved.current = true;
    put(held(p, known.current.size, known.current.view));
  };
  const center = () => ({ x: known.current.view.width / 2, y: known.current.view.height / 2 });
  const act = useRef({
    move,
    zoom: (by: number, at: Point = center()) => move(zoomed(now.current, at, by)),
    by: (x: number, y: number) => move({ ...now.current, x: now.current.x + x, y: now.current.y + y }),
    fit: () => move(fitted(known.current.size, known.current.view)),
    /** Moves no further than needed to have an element in the window. */
    show: (e: Element) => {
      if (!window_.current) return;
      const w = window_.current.getBoundingClientRect();
      const r = e.getBoundingClientRect();
      const way = (from: number, to: number, start: number, end: number) => (from < start + edge ? start + edge - from : to > end - edge ? Math.max(end - edge - to, start + edge - from) : 0);
      const x = way(r.left, r.right, w.left, w.right);
      const y = way(r.top, r.bottom, w.top, w.bottom);
      if (x || y) act.current.by(x, y);
    },
  });

  useLayoutEffect(() => {
    const was = known.current;
    known.current = { view, ...layout };
    if (!view.width) return;
    if (was.fresh !== fresh) moved.current = false;
    else if (was.turn !== layout.turn) moved.current = true;
    const [a, b] = [was, layout].map((l) => l.places.get(layout.turn.key));
    const { x, y, zoom } = now.current;
    const same = a && b ? { x: x + (a[0] - b[0]) * zoom, y: y + (a[1] - b[1]) * zoom, zoom } : now.current;
    put(moved.current ? held(same, size, view) : begun(size, view, middle));
    if (was.turn === layout.turn) return;
    // What a card just opened is beside it, perhaps outside the window.
    const rows = layout.turn.card?.parentElement?.querySelectorAll("[aria-pressed]") ?? [];
    const row = rows[Math.floor(rows.length / 2)];
    if (row) act.current.show(row);
  });

  const there = view.width > 0;
  useLayoutEffect(() => {
    const w = window_.current;
    if (!w || !there) return;
    const on = new AbortController();
    const { signal } = on;
    const local = (e: MouseEvent): Point => {
      const r = w.getBoundingClientRect();
      return { x: e.clientX - r.left, y: e.clientY - r.top };
    };
    const fingers = new Map<number, Point>();
    let from: Point | undefined;
    let dragging = false;
    const spread = () => {
      const [a, b] = [...fingers.values()] as [Point, Point];
      return { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2, wide: Math.max(1, Math.hypot(a.x - b.x, a.y - b.y)) };
    };
    w.addEventListener("pointerdown", (e) => {
      if (e.button !== 0) return;
      if (!fingers.size) dragging = false;
      if (fingers.size < 2) fingers.set(e.pointerId, local(e));
      if (fingers.size === 1) from = local(e);
    }, { signal });
    w.addEventListener("pointermove", (e) => {
      const last = fingers.get(e.pointerId);
      if (!last) return;
      const at = local(e);
      const two = fingers.size === 2;
      if (!dragging) {
        // A hand is never quite still, so a click may move a little.
        if (!two && Math.hypot(at.x - from!.x, at.y - from!.y) < 5) return;
        dragging = true;
        w.dataset.dragging = "";
      }
      // From here on the window gets everything of this pointer, also when it leaves, and no button under it gets a click.
      if (!w.hasPointerCapture(e.pointerId)) w.setPointerCapture(e.pointerId);
      if (two) {
        const before = spread();
        fingers.set(e.pointerId, at);
        const after = spread();
        const p = zoomed(now.current, before, after.wide / before.wide);
        move({ ...p, x: p.x + after.x - before.x, y: p.y + after.y - before.y });
      } else {
        fingers.set(e.pointerId, at);
        act.current.by(at.x - last.x, at.y - last.y);
      }
    }, { signal });
    const up = (e: PointerEvent) => {
      if (!fingers.delete(e.pointerId) || fingers.size) return;
      delete w.dataset.dragging;
      // The click of this pointer comes right after this.
      setTimeout(() => {
        if (!fingers.size) dragging = false;
      });
    };
    // Outside too, because a pointer that has not moved far is not captured.
    window.addEventListener("pointerup", up, { signal });
    window.addEventListener("pointercancel", up, { signal });
    w.addEventListener("click", (e) => {
      if (!dragging) return;
      e.stopPropagation();
      e.preventDefault();
    }, { signal, capture: true });
    w.addEventListener("dragstart", (e) => e.preventDefault(), { signal });

    let wheel = { at: -1000, notched: false };
    w.addEventListener("wheel", (e) => {
      // One movement of the hand stays what it was at its start.
      wheel = { at: e.timeStamp, notched: e.timeStamp - wheel.at < 250 ? wheel.notched : notched(e as WheelEvent & { wheelDeltaY?: number }) };
      const unit = e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? 400 : 1;
      if (e.ctrlKey || e.metaKey || (wheel.notched && !e.shiftKey)) {
        e.preventDefault();
        const strength = wheel.notched ? 0.0016 : 0.01; // a pinch arrives as a wheel with Ctrl and small steps
        act.current.zoom(Math.exp(-between(e.deltaY * unit, -240, 240) * strength), local(e));
        return;
      }
      const p = scrolled(now.current, e.deltaX * unit, e.deltaY * unit, known.current.size, known.current.view);
      // At its edge, the page scrolls on.
      if (p.x === now.current.x && p.y === now.current.y) return;
      e.preventDefault();
      moved.current = true;
      put(p);
    }, { signal, passive: false });

    w.addEventListener("focusin", (e) => {
      if (e.target !== w && (e.target as Element).matches(":focus-visible")) act.current.show(e.target as Element);
    }, { signal });
    w.addEventListener("keydown", (e) => {
      if (e.target !== w || e.ctrlKey || e.metaKey || e.altKey) return;
      const step = 60;
      const does: Record<string, () => void> = {
        ArrowLeft: () => act.current.by(step, 0),
        ArrowRight: () => act.current.by(-step, 0),
        ArrowUp: () => act.current.by(0, step),
        ArrowDown: () => act.current.by(0, -step),
        "+": () => act.current.zoom(1.25),
        "-": () => act.current.zoom(0.8),
        "0": () => act.current.fit(),
      };
      if (!does[e.key]) return;
      e.preventDefault();
      does[e.key]!();
    }, { signal });
    return () => on.abort();
  }, [there]);
  return act.current;
}
