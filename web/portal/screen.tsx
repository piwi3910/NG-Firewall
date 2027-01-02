import { ClipboardList } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useVnc } from "../src/vnc";
import { type App, Clipboard, SignIn, Warning } from "./parts";

/** The screen of a computer with VNC. */
export function Screen({ app }: { app: App }) {
  const box = useRef<HTMLDivElement>(null);
  const { screen, state, wants, answer, again } = useVnc(box, `/api/vnc?${new URLSearchParams({ name: app.name })}`, "The connection to the computer is closed.");
  const open = state === "open";
  const [copied, setCopied] = useState("");
  const [clipboard, setClipboard] = useState(false);
  useEffect(() => {
    const rfb = screen.current;
    if (!open || !rfb) return;
    const copy = (e: Event) => {
      const { text } = (e as CustomEvent<{ text: string }>).detail;
      setCopied(text);
      // Not every browser allows this. The button Clipboard always works.
      void navigator.clipboard?.writeText(text).catch(() => {});
    };
    rfb.addEventListener("clipboard", copy);
    return () => rfb.removeEventListener("clipboard", copy);
  }, [open, screen]);
  const send = (text: string) => {
    setCopied(text);
    screen.current?.clipboardPasteFrom(text);
  };
  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3 p-3">
      {wants.length > 0 ? <SignIn app={app} wants={wants} onAnswer={answer} /> : state === "opening" ? <p className="text-soft">Opening…</p> : !open && <Warning again={again}>{state}</Warning>}
      <div ref={box} className={`min-h-0 flex-1 overflow-hidden ${open ? "" : "hidden"}`} />
      {open && clipboard && <Clipboard text={copied} onSend={send} />}
      {open && (
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            className="az-btn az-btn--secondary"
            onClick={() => {
              screen.current?.sendCtrlAltDel();
              screen.current?.focus();
            }}
          >
            Send Ctrl Alt Del
          </button>
          <button type="button" className="az-btn az-btn--secondary" aria-expanded={clipboard} onClick={() => setClipboard(!clipboard)}>
            <ClipboardList size={16} aria-hidden /> Clipboard
          </button>
        </div>
      )}
    </div>
  );
}
