import { type ReactNode, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";

/** Keeps a small box on the screen, next to what it is about. Lists that scroll do not cut it off. */
function Near({ at, className, children, ...rest }: { at: { left: number; top: number; bottom: number }; className: string; children: ReactNode } & Omit<React.ComponentProps<"div">, "children">) {
  const ref = useRef<HTMLDivElement>(null);
  const [place, setPlace] = useState({ left: at.left, top: at.bottom });
  useLayoutEffect(() => {
    const { offsetWidth: w, offsetHeight: h } = ref.current!;
    const below = at.bottom + 4;
    setPlace({ left: Math.max(8, Math.min(at.left, window.innerWidth - w - 8)), top: below + h > window.innerHeight - 8 ? Math.max(8, at.top - h - 4) : below });
  }, [at.left, at.top]);
  return createPortal(
    <div ref={ref} {...rest} className={`fixed z-50 rounded-md border border-line-strong bg-raised shadow-2xl ${className}`} style={place}>
      {children}
    </div>,
    document.body,
  );
}

/** What one can do with something, next to its button or where one clicked with the right button. */
export function NearMenu({ label, at, onClose, children }: { label: string; at: { left: number; top: number; bottom: number }; onClose: () => void; children: ReactNode }) {
  const box = () => document.querySelector<HTMLElement>("[data-near-menu]");
  useEffect(() => {
    const before = document.activeElement as HTMLElement | null;
    box()?.querySelector<HTMLElement>("button:not(:disabled)")?.focus();
    const away = (e: Event) => {
      if (!box()?.contains(e.target as Node)) onClose();
    };
    document.addEventListener("pointerdown", away, true);
    window.addEventListener("resize", onClose);
    document.addEventListener("scroll", onClose, true);
    return () => {
      document.removeEventListener("pointerdown", away, true);
      window.removeEventListener("resize", onClose);
      document.removeEventListener("scroll", onClose, true);
      if (document.activeElement === document.body) before?.focus();
    };
  }, []);
  return (
    <Near
      at={at}
      data-near-menu=""
      aria-label={label}
      role="group"
      className="w-60 p-1.5"
      onClick={onClose}
      onContextMenu={(e) => e.preventDefault()}
      onKeyDown={(e) => {
        if (e.key === "Escape") onClose();
        const d = e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : 0;
        if (!d) return;
        e.preventDefault();
        const all = [...box()!.querySelectorAll<HTMLElement>("button:not(:disabled)")];
        all[(all.indexOf(document.activeElement as HTMLElement) + d + all.length) % all.length]?.focus();
      }}
    >
      {children}
    </Near>
  );
}

/** Shows more about something while the pointer or the keyboard is on it. */
export function Hover({ card, children }: { card: () => ReactNode; children: ReactNode }) {
  const [at, setAt] = useState<DOMRect | null>(null);
  const timer = useRef(0);
  const id = useId();
  const box = useRef<HTMLSpanElement>(null);
  const stop = () => {
    clearTimeout(timer.current);
    setAt(null);
  };
  useEffect(() => stop, []);
  useEffect(() => {
    if (!at) return;
    document.addEventListener("scroll", stop, true);
    return () => document.removeEventListener("scroll", stop, true);
  }, [at]);
  // Screen readers read it with what has the focus.
  useEffect(() => {
    const on = at && box.current?.querySelector("a, button, [tabindex]");
    if (!on) return;
    on.setAttribute("aria-describedby", id);
    return () => on.removeAttribute("aria-describedby");
  }, [at]);
  const start = (e: React.SyntheticEvent<HTMLElement>, wait: number) => {
    const here = e.currentTarget.getBoundingClientRect();
    clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setAt(here), wait);
  };
  return (
    <span ref={box} className="inline-flex max-w-full" onPointerEnter={(e) => e.pointerType === "mouse" && start(e, 250)} onPointerLeave={stop} onPointerDown={stop} onFocus={(e) => e.target.matches(":focus-visible") && start(e, 0)} onBlur={stop}>
      {children}
      {at && (
        <Near at={at} id={id} role="tooltip" className="pointer-events-none max-w-80 min-w-48 p-3 text-sm">
          {card()}
        </Near>
      )}
    </span>
  );
}
