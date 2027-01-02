import { BookOpen, CircleQuestionMark } from "lucide-react";
import { createContext, type ReactNode, useContext, useEffect, useId, useLayoutEffect, useRef, useState } from "react";

const site = "https://azrtydxb.github.io/Kuvryn-Guard/";

/**
 * What stands behind a question mark. text has paragraphs with an empty line between them. Lines that start
 * with "- " are a list, and `this` is a value as one types it. doc is the page of the documentation and its
 * heading, such as "vpn#tunnels". Without it, the link goes to the page that Docs says.
 */
export type Topic = { text: string; doc?: string };
export type About = string | Topic;

/** The page of the documentation about what is around, such as "vpn". */
export const Docs = createContext("");

export const docsPage = (doc: string) => {
  const [page = "", part] = doc.split("#");
  return `${site}${page && `${page}/`}${part ? `#${part}` : ""}`;
};

/** The text alone, for screen readers. */
export const plain = (about: About) => (typeof about === "string" ? about : about.text).replaceAll("`", "").replace(/\s*\n(- )?\s*/g, " ");

const inline = (line: string) => line.split("`").map((t, i) => (i % 2 ? <code key={i} className="rounded-sm bg-hover px-1 font-mono text-[0.95em] break-words text-ink">{t}</code> : t));

/** Text of a topic. It uses no blocks of HTML, so that it can stand anywhere. */
function Text({ children }: { children: string }) {
  return children.split(/\n\s*\n/).map((part, i) => {
    const lines = part.split("\n").map((l) => l.trim()).filter(Boolean);
    const list = lines.filter((l) => l.startsWith("- "));
    const words = lines.filter((l) => !l.startsWith("- ")).join(" ");
    return (
      <span key={i} className="block not-first:mt-2">
        {words && <span className="block">{inline(words)}</span>}
        {list.map((l) => (
          <span key={l} className="mt-1 flex gap-2">
            <span aria-hidden className="text-soft">•</span>
            <span className="min-w-0">{inline(l.slice(2))}</span>
          </span>
        ))}
      </span>
    );
  });
}

/** Closes the card that is open, as there is never more than one. */
let shut = () => {};

/**
 * A question mark that explains what stands next to it, with a link into the documentation. Its card shows
 * while the pointer is on one of them, and a click keeps it open. In a form, F1 opens the one of an input,
 * and Tab passes it by.
 */
export function Help({ title, about, form = false, className = "" }: { title: string; about: About; /** It belongs to an input. */ form?: boolean; className?: string }) {
  const page = useContext(Docs);
  const [open, setOpen] = useState<"" | "near" | "kept">("");
  const button = useRef<HTMLButtonElement>(null);
  const card = useRef<HTMLSpanElement>(null);
  const timer = useRef(0);
  const id = useId();
  const doc = (typeof about === "string" ? undefined : about.doc) ?? page;
  const later = (to: "" | "near", ms: number) => {
    clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setOpen((now) => (now === "kept" ? now : to)), ms);
  };
  useEffect(() => () => clearTimeout(timer.current), []);
  useLayoutEffect(() => {
    const [b, c] = [button.current, card.current];
    if (!open || !b || !c) return;
    // As a popover it is above dialogs, and a list that scrolls does not cut it off.
    c.showPopover();
    const at = b.getBoundingClientRect();
    const below = at.bottom + 6;
    c.style.left = `${Math.max(8, Math.min(at.left - 12, innerWidth - c.offsetWidth - 8))}px`;
    c.style.top = `${below + c.offsetHeight > innerHeight - 8 ? Math.max(8, at.top - c.offsetHeight - 6) : below}px`;
  }, [open]);
  useEffect(() => {
    if (!open) return;
    const close = () => {
      clearTimeout(timer.current);
      setOpen("");
    };
    shut();
    shut = close;
    const inside = (e: Event) => e.target instanceof Node && (button.current?.contains(e.target) || card.current?.contains(e.target));
    const away = (e: Event) => !inside(e) && close();
    const key = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      // Only the card closes, and not the dialog below it.
      e.preventDefault();
      e.stopPropagation();
      if (card.current?.contains(document.activeElement)) button.current?.focus();
      close();
    };
    document.addEventListener("pointerdown", away, true);
    document.addEventListener("scroll", away, true);
    document.addEventListener("keydown", key, true);
    window.addEventListener("resize", close);
    return () => {
      if (shut === close) shut = () => {};
      document.removeEventListener("pointerdown", away, true);
      document.removeEventListener("scroll", away, true);
      document.removeEventListener("keydown", key, true);
      window.removeEventListener("resize", close);
    };
  }, [open !== ""]);
  return (
    <span className={`inline-flex shrink-0 align-middle ${className}`} onPointerEnter={(e) => e.pointerType === "mouse" && later("near", 120)} onPointerLeave={(e) => e.pointerType === "mouse" && later("", 250)}>
      <button
        ref={button}
        type="button"
        data-help=""
        tabIndex={form ? -1 : undefined}
        aria-label={`Help: ${title}`}
        aria-expanded={open !== ""}
        aria-controls={open ? id : undefined}
        className={`relative rounded-full transition-colors after:absolute after:-inset-1.5 hover:text-link pointer-coarse:after:-inset-3 ${open ? "text-link" : "text-soft"}`}
        onClick={(e) => {
          // It can stand in something that takes clicks itself, such as a row or the label of a choice.
          e.preventDefault();
          e.stopPropagation();
          clearTimeout(timer.current);
          setOpen(open === "kept" ? "" : "kept");
        }}
      >
        <CircleQuestionMark size={14} aria-hidden />
      </button>
      {open && (
        <span
          ref={card}
          id={id}
          popover="manual"
          role="note"
          aria-label={title}
          className="fixed inset-auto m-0 max-h-[min(26rem,calc(100dvh-16px))] w-max max-w-[min(25rem,calc(100vw-16px))] cursor-auto overflow-y-auto rounded-md border border-line-strong bg-raised px-3.5 py-3 text-left text-sm leading-relaxed font-normal tracking-normal whitespace-normal text-ink-2 normal-case shadow-2xl"
          onClick={(e) => e.stopPropagation()}
        >
          <span className="mb-1 block font-semibold text-ink">{title}</span>
          <Text>{typeof about === "string" ? about : about.text}</Text>
          <a href={docsPage(doc)} target="_blank" rel="noreferrer" className="mt-2.5 flex items-center gap-1.5 border-t border-line pt-2 text-link hover:underline">
            <BookOpen size={13} aria-hidden /> Read more in the documentation
          </a>
        </span>
      )}
    </span>
  );
}

/** For the element around an input: F1 opens its help. */
export const onF1 = (e: React.KeyboardEvent<HTMLElement>) => {
  if (e.key !== "F1" || e.defaultPrevented) return;
  const help = e.currentTarget.querySelector<HTMLElement>("[data-help]");
  if (!help) return;
  e.preventDefault();
  help.click();
};

/** Something with its question mark behind it. */
export const Helped = ({ title, about, children }: { title: string; about?: About; children: ReactNode }) => (
  <span className="inline-flex min-w-0 items-center gap-1.5">
    <span className="min-w-0">{children}</span>
    {about && <Help title={title} about={about} />}
  </span>
);
