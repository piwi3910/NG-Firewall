import { ArrowLeft, CircleCheck } from "lucide-react";
import { type FormEvent, useState } from "react";
import { Warning } from "./parts";

/** Lets an SSH program in that shows a code, for users who have no password or key on the firewall. */
export function Code({ user }: { user: string }) {
  const [code, setCode] = useState("");
  const [address, setAddress] = useState<string>();
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const ask = async (confirm: boolean) => {
    setBusy(true);
    setError("");
    try {
      const r = await fetch("/api/code", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code, confirm }), redirect: "error" });
      if (r.ok) {
        setAddress(((await r.json()) as { address: string }).address);
        setDone(confirm);
      } else {
        setAddress(undefined);
        setError((await r.text()).trim());
      }
    } catch {
      setError("The firewall does not answer. Try again.");
    }
    setBusy(false);
  };
  const send = (e: FormEvent) => {
    e.preventDefault();
    void ask(false);
  };
  return (
    <main className="mx-auto w-full max-w-md flex-1 px-4 py-6">
      <a href="/" className="az-btn az-btn--ghost">
        <ArrowLeft size={16} aria-hidden /> Back
      </a>
      <div className="mt-4 space-y-4 rounded-lg border border-line bg-panel p-5">
        <h2 className="font-display text-lg font-semibold">Sign in to SSH</h2>
        {error && <Warning>{error}</Warning>}
        {done ? (
          <p role="status" className="flex items-start gap-2">
            <CircleCheck size={18} aria-hidden className="mt-0.5 shrink-0 text-good" /> Press Enter in your SSH program to continue.
          </p>
        ) : address !== undefined ? (
          <>
            <p>
              An SSH program at <strong className="font-mono">{address}</strong> wants to sign in as <strong className="break-words">{user}</strong>.
            </p>
            <p className="text-sm text-ink-2">Allow this only if you started it yourself just now. Somebody who sent you a code wants to use your account.</p>
            <div className="flex flex-wrap gap-2">
              <button type="button" className="az-btn az-btn--primary" disabled={busy} onClick={() => void ask(true)}>
                Allow
              </button>
              <button type="button" className="az-btn az-btn--secondary" onClick={() => (setAddress(undefined), setCode(""))}>
                Cancel
              </button>
            </div>
          </>
        ) : (
          <form onSubmit={send} className="space-y-4">
            <label className="block text-sm">
              <span className="font-medium">Code from your SSH program</span>
              <input
                className="az-input mt-1 w-full font-mono tracking-widest uppercase"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                placeholder="XXXX-XXXX"
                maxLength={12}
                required
                autoFocus
                autoComplete="off"
                spellCheck={false}
              />
            </label>
            <button type="submit" className="az-btn az-btn--primary" disabled={busy}>
              Continue
            </button>
          </form>
        )}
      </div>
    </main>
  );
}
