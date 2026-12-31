import { useEffect, useState } from "react";
import { type Change, client, take, useAction, useRights, useStatus, useWholeDraft } from "./api";
import { Button, Check, Dialog, Notice } from "./ui";

const signs = { added: "+", removed: "−", changed: "~", moved: "↕" };
const colors = { added: "text-good", removed: "text-bad", changed: "text-warn", moved: "text-warn" };

export function Changes({ list, none }: { list: Change[]; none: string }) {
  if (list.length === 0) return <p className="text-soft">{none}</p>;
  return (
    <ul className="divide-y divide-line rounded-md border border-line">
      {list.map((c, i) => (
        <li key={i} className="flex gap-3 px-3 py-2">
          <span aria-label={c.kind} className={`w-3 shrink-0 text-center font-bold ${colors[c.kind]}`}>
            {signs[c.kind]}
          </span>
          <div className="min-w-0">
            <p className="font-mono text-sm break-words">{c.path.join(" › ")}</p>
            {(c.before !== undefined || c.after !== undefined) && (
              <p className="mt-0.5 text-sm break-words">
                {c.before !== undefined && <del className="text-soft">{c.before}</del>}
                {c.before !== undefined && c.after !== undefined && " → "}
                {c.after}
              </p>
            )}
          </div>
        </li>
      ))}
    </ul>
  );
}

/** Where the firewall is after a commit that takes away the address in the browser. */
function movesTo(changes: Change[]): string | undefined {
  const here = window.location.hostname.replace(/[[\]]/g, "");
  const list = (s?: string) => (s ?? "").split(/[\s,]+/).map((a) => a.split("/")[0] ?? "");
  const c = changes.find((x) => x.path[0] === "interfaces" && list(x.before).includes(here));
  if (!c || changes.some((x) => x.path[0] === "interfaces" && list(x.after).includes(here))) return undefined;
  return list(c.after).find((a) => /^[\d.]+$/.test(a)) ?? "";
}

function Review({ onClose }: { onClose: () => void }) {
  const draft = useWholeDraft();
  const [comment, setComment] = useState("");
  const [timed, setTimed] = useState(true);
  const [minutes, setMinutes] = useState(5);
  // Commit what was reviewed, not what someone else changed meanwhile.
  const [seen, setSeen] = useState(draft.data);
  const commit = useAction(() => take(client.POST("/config/commit", { body: { revision: seen?.revision ?? 0, comment: comment || undefined, confirmMinutes: timed ? minutes : 0 } })));
  const discard = useAction(() => take(client.DELETE("/config/draft")));
  if (!seen) return null;
  const next = movesTo(seen.changes);
  const moved = draft.data && draft.data.revision !== seen.revision;
  return (
    <Dialog side title="Review and commit" onClose={onClose}>
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          commit.mutate(undefined, { onSuccess: onClose });
        }}
      >
        {(commit.error ?? discard.error) && <Notice tone="bad">{(commit.error ?? discard.error)?.message}</Notice>}
        {moved && (
          <Notice tone="warn">
            Someone else changed the draft.{" "}
            <button type="button" className="font-semibold underline" onClick={() => setSeen(draft.data)}>
              Show the new changes
            </button>
          </Notice>
        )}
        {seen.problems.length > 0 && (
          <Notice tone="bad">
            <p className="font-semibold">Fix these first</p>
            <ul className="mt-1 space-y-1">
              {seen.problems.map((p, i) => (
                <li key={i}>
                  {p.path.join(" › ")}: {p.message}
                </li>
              ))}
            </ul>
          </Notice>
        )}
        {next !== undefined && (
          <Notice tone="warn">
            <p>
              This page uses an address that the firewall gives up. After the commit, disconnect your computer from the network and connect it again, so it gets a new address.
              {next && ` Then open https://${next}, sign in and choose “Keep the change”.`}
            </p>
          </Notice>
        )}
        <Changes list={seen.changes} none="The draft has no changes." />
        <div>
          <label htmlFor="comment" className="mb-2 block text-sm font-medium text-ink-2">
            Comment
          </label>
          <input id="comment" className="field" maxLength={500} value={comment} onChange={(e) => setComment(e.target.value)} placeholder="What is this change for?" />
        </div>
        <div>
          <div className="flex items-center gap-2.5">
            <Check aria-label="Go back by itself unless I confirm" checked={timed} onChange={(e) => setTimed(e.target.checked)} />
            <span>
              Go back by itself unless I confirm within{" "}
              <input type="number" aria-label="Minutes to confirm" min={1} max={60} required={timed} disabled={!timed} className="field mx-1 inline-block w-16 px-2 py-1" value={minutes} onChange={(e) => setMinutes(e.target.valueAsNumber)} /> minutes
            </span>
          </div>
          <p className="mt-1 pl-[26px] text-xs text-soft">Protects you if the change cuts off your own access.</p>
        </div>
        <div className="flex justify-between gap-2 border-t border-line pt-4">
          <Button look="danger" disabled={discard.isPending || seen.changes.length === 0} onClick={() => discard.mutate(undefined, { onSuccess: onClose })}>
            Discard changes
          </Button>
          <Button look="main" type="submit" disabled={commit.isPending || seen.problems.length > 0 || seen.changes.length === 0}>
            {commit.isPending ? "Committing…" : "Commit"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function Countdown({ until }: { until: string }) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);
  const s = Math.max(0, Math.round((Date.parse(until) - now) / 1000));
  return (
    <span className="tabular-nums">
      {Math.floor(s / 60)}:{String(s % 60).padStart(2, "0")}
    </span>
  );
}

/** Shows uncommitted changes and commits that wait for confirmation. */
export function CommitBar() {
  const draft = useWholeDraft();
  const status = useStatus();
  const { operate } = useRights();
  const [open, setOpen] = useState(false);
  const confirm = useAction(() => take(client.POST("/config/confirm")));
  const back = useAction(() => take(client.DELETE("/config/confirm")));
  const until = status.data?.version.confirmBy;
  const n = draft.data?.changes.length ?? 0;
  const bad = draft.data?.problems.length ?? 0;
  return (
    <>
      {until && (
        <div role="status" className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b border-line bg-raised px-5 py-2.5 md:px-9">
          <p>
            <strong className="text-warn">Is everything still working?</strong> The previous version returns in <Countdown until={until} />.
            {(confirm.error ?? back.error) && <span className="ml-2 text-bad">{(confirm.error ?? back.error)?.message}</span>}
          </p>
          <div className={operate ? "flex gap-2" : "hidden"}>
            <Button disabled={back.isPending} onClick={() => back.mutate(undefined)}>
              Go back now
            </Button>
            <Button look="main" disabled={confirm.isPending} onClick={() => confirm.mutate(undefined)}>
              Keep the change
            </Button>
          </div>
        </div>
      )}
      {!until && n > 0 && (
        <div role="status" className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b border-line bg-raised px-5 py-2.5 md:px-9">
          <p>
            <strong>
              {n} uncommitted {n === 1 ? "change" : "changes"}
            </strong>
            {bad > 0 && (
              <span className="ml-2 text-bad">
                {bad} {bad === 1 ? "problem" : "problems"} to fix
              </span>
            )}
          </p>
          {operate && (
            <Button look="main" onClick={() => setOpen(true)}>
              Review and commit
            </Button>
          )}
        </div>
      )}
      {open && <Review onClose={() => setOpen(false)} />}
    </>
  );
}
