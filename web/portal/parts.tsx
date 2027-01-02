import { TriangleAlert } from "lucide-react";
import { type FormEvent, type ReactNode, useState } from "react";

/** Something that the user may open. */
export type App = { kind: "website" | "ssh" | "vnc" | "rdp"; name: string; label: string; description?: string; link?: string; files?: boolean };

export function Warning({ children, again }: { children: ReactNode; again?: () => void }) {
  return (
    <div role="alert" className="az-alert az-alert--warn text-ink">
      <TriangleAlert size={16} aria-hidden className="mt-0.5 shrink-0 text-warn" />
      <div className="az-alert__body flex flex-wrap items-center gap-3 break-words">
        <span className="flex-1">{children}</span>
        {again && (
          <button type="button" className="az-btn az-btn--secondary" onClick={again}>
            Reconnect
          </button>
        )}
      </div>
    </div>
  );
}

const words: Record<string, string> = { username: "Username", password: "Password", target: "Target" };

/** Asks for what the computer itself wants to know. */
export function SignIn({ app, wants, onAnswer }: { app: App; wants: string[]; onAnswer: (given: Record<string, string>) => void }) {
  const send = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    onAnswer(Object.fromEntries([...new FormData(e.currentTarget)].map(([k, v]) => [k, String(v)])));
  };
  return (
    <form onSubmit={send} className="mx-auto mt-10 w-full max-w-sm space-y-4 rounded-lg border border-line bg-panel p-5">
      <p className="text-sm text-ink-2">{app.label} asks for its own {wants.includes("username") ? "username and password" : "password"}.</p>
      {wants.map((w, n) => (
        <label key={w} className="block text-sm">
          <span className="font-medium">{words[w] ?? w}</span>
          <input name={w} type={w === "password" ? "password" : "text"} required autoFocus={n === 0} autoComplete="off" autoCapitalize="none" spellCheck={false} className="az-input mt-1 w-full" />
        </label>
      ))}
      <button type="submit" className="az-btn az-btn--primary">
        Open the screen
      </button>
    </form>
  );
}

/** What was copied on the computer, and what to paste there. */
export function Clipboard({ text, onSend }: { text: string; onSend: (text: string) => void }) {
  const [own, setOwn] = useState<string>();
  const [trouble, setTrouble] = useState("");
  const paste = async () => {
    try {
      const t = await navigator.clipboard.readText();
      setOwn(t);
      onSend(t);
      setTrouble("");
    } catch {
      setTrouble("The browser does not allow this. Paste the text into the field instead.");
    }
  };
  return (
    <div className="space-y-2 rounded-lg border border-line bg-panel p-3">
      <label className="block text-sm">
        <span className="font-medium">Clipboard of the computer</span>
        <textarea
          rows={3}
          className="az-input mt-1 h-auto! w-full py-2 font-mono"
          value={own ?? text}
          onChange={(e) => {
            setOwn(e.target.value);
            onSend(e.target.value);
          }}
          onFocus={() => setOwn(own ?? text)}
          onBlur={() => setOwn(undefined)}
        />
      </label>
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" className="az-btn az-btn--secondary" onClick={() => void paste()}>
          Paste from this device
        </button>
        <button type="button" className="az-btn az-btn--secondary" onClick={() => void navigator.clipboard.writeText(own ?? text).catch(() => setTrouble("The browser does not allow this. Copy the text from the field instead."))}>
          Copy to this device
        </button>
        {trouble && <span className="text-sm text-soft">{trouble}</span>}
      </div>
    </div>
  );
}
