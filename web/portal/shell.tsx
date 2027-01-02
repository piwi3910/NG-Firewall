import { ArrowLeft, Copy, Users } from "lucide-react";
import { useCallback, useRef, useState } from "react";
import { Console, type Handle } from "../src/console";
import { type App, Warning } from "./parts";

type Shared = { key: string; type: boolean; guests: string[] };

const trouble = (text: string, again: () => void) => <Warning again={again}>{text}</Warning>;

/** A terminal on a server, which the user can share with others who may use the server too. */
export function Shell({ app, onExit }: { app: App; onExit: () => void }) {
  const [shared, setShared] = useState<Shared>();
  const [copied, setCopied] = useState(false);
  const term = useRef<Handle>(null);
  const open = useCallback((h: Handle) => {
    term.current = h;
    setShared(undefined); // a new session is not shared yet
  }, []);
  const text = useCallback((t: string) => {
    const m = JSON.parse(t) as { shared?: Shared };
    if (m.shared) setShared(m.shared);
  }, []);
  const link = `${window.location.origin}/?join=${shared?.key}`;
  const order = (share: boolean, type = false) => {
    term.current?.send({ share, type });
    setCopied(false);
  };
  return (
    <>
      <div className="flex flex-wrap items-center gap-2 border-b border-line bg-panel px-3 py-1.5 text-sm">
        {shared?.key ? (
          <>
            <input readOnly aria-label="Link to this terminal" className="az-input min-w-0 flex-1 font-mono text-xs md:max-w-md" value={link} onFocus={(e) => e.target.select()} />
            <button type="button" className="az-btn az-btn--secondary" onClick={() => void navigator.clipboard.writeText(link).then(() => setCopied(true), () => {})}>
              <Copy size={16} aria-hidden /> {copied ? "Copied" : "Copy link"}
            </button>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={shared.type} onChange={(e) => order(true, e.target.checked)} /> Others can type
            </label>
            <button type="button" className="az-btn az-btn--secondary" onClick={() => order(false)}>
              Stop sharing
            </button>
            <span role="status" className="text-soft">
              {shared.guests.length ? `Here now: ${shared.guests.join(", ")}` : `For users of this portal who may open ${app.label}.`}
            </span>
          </>
        ) : (
          <button type="button" className="az-btn az-btn--ghost" onClick={() => order(true)}>
            <Users size={16} aria-hidden /> Share this terminal
          </button>
        )}
      </div>
      <Console address={`/api/ssh?${new URLSearchParams({ name: app.name })}`} onExit={onExit} onOpen={open} onText={text} trouble={trouble} />
    </>
  );
}

/** The terminal of somebody else, from a link. */
export function Joined({ at }: { at: string }) {
  const [over, setOver] = useState(false);
  const size = useCallback((t: string, h: Handle) => {
    const m = JSON.parse(t) as { cols?: number; rows?: number };
    if (m.cols && m.rows) h.size(m.cols, m.rows);
  }, []);
  return (
    <div className="flex h-dvh flex-col">
      <div className="flex items-center gap-2 border-b border-line bg-panel px-3 py-2">
        <a href="/" className="az-btn az-btn--ghost">
          <ArrowLeft size={16} aria-hidden /> Back
        </a>
        <h1 className="min-w-0 flex-1 truncate font-medium">Shared terminal</h1>
      </div>
      {over ? (
        <div className="p-3">
          <Warning>This terminal is no longer shared.</Warning>
        </div>
      ) : (
        <Console fixed address={`/api/join?${new URLSearchParams({ key: at })}`} onExit={() => setOver(true)} onText={size} trouble={trouble} />
      )}
    </div>
  );
}
