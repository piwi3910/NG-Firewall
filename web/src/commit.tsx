import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { type Change, type Problem, client, take, useAction, useRights, useStatus, useWholeDraft } from "./api";
import { useSecurityCheck } from "./pages/securitycheck";
import { scope } from "./scope";
import { Button, Check, Dialog, Notice, when } from "./ui";
import { Help } from "./help";
import { moved as movedTo, usualPort, webOrigin } from "./webport";

const signs = { added: "+", removed: "−", changed: "~", renamed: "~", moved: "↕" };
const colors = { added: "text-good", removed: "text-bad", changed: "text-warn", renamed: "text-warn", moved: "text-warn" };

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
                {c.kind === "renamed" && <span className="text-soft"> (new name, also everywhere it is used)</span>}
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

/** The port of the web interface after a commit that changes it. */
function newPort(changes: Change[]): number | undefined {
  const c = changes.find((x) => x.path[0] === "system" && x.path[1] === "webPort");
  return c && Number(c.after ?? usualPort);
}

const portNow = () => take(client.GET("/config/running")).then((c) => c.system.webPort ?? usualPort);

/** Does something that can move the web interface to another port, and goes there with it. */
async function following<T>(act: () => Promise<T>): Promise<T> {
  if (scope.kind !== "own") return act();
  const was = await portNow().catch(() => undefined);
  const done = await act();
  // The open connection stays, so this still gets an answer.
  const now = await portNow().catch(() => was);
  const to = was && now && movedTo(window.location, was, now);
  if (to) setTimeout(() => window.location.assign(to), 1500);
  return done;
}

/** Settings that stay, for hardware that is not there. */
export function Missing({ list }: { list: Problem[] }) {
  if (list.length === 0) return null;
  return (
    <Notice tone="warn">
      <p className="font-semibold">These settings have no effect until the hardware is there</p>
      <ul className="mt-1 space-y-1">
        {list.map((p, i) => (
          <li key={i}>
            {p.path.join(" › ")}: {p.message}
          </li>
        ))}
      </ul>
    </Notice>
  );
}

/** What stands in the way of a commit, and what it does to this page. */
function Before({ changes, problems, missing = [] }: { changes: Change[]; problems: Problem[]; /** Settings without hardware that may stay. */ missing?: Problem[] }) {
  const next = movesTo(changes);
  const port = newPort(changes);
  return (
    <>
        {problems.length > 0 && (
          <Notice tone="bad">
            <p className="font-semibold">Fix these first</p>
            <ul className="mt-1 space-y-1">
              {problems.map((p, i) => (
                <li key={i}>
                  {p.path.join(" › ")}: {p.message}
                </li>
              ))}
            </ul>
          </Notice>
        )}
        <Missing list={missing} />
        {next !== undefined && (
          <Notice tone="warn">
            <p>
              This page uses an address that the firewall gives up. After the commit, disconnect your computer from the network and connect it again, so it gets a new address.
              {next && ` Then open ${webOrigin(next, port ?? (Number(window.location.port) || 443))}, sign in and choose “Keep the change”.`}
            </p>
          </Notice>
        )}
        {port !== undefined && next === undefined && scope.kind === "own" && (
          <Notice tone="warn">After the commit, the web interface and API answer on TCP port {port}. This page goes to {webOrigin(window.location.hostname, port)}. Change the port in the URL of API clients.</Notice>
        )}
    </>
  );
}

/** What the draft makes less safe. It is only a warning. */
function LessSafe() {
  const found = useSecurityCheck(true).data?.findings.filter((f) => f.new && !f.accepted && (f.kind === "security" || f.importance !== "low"));
  if (!found?.length) return null;
  return (
    <Notice tone="warn">
      <p className="font-semibold">The security check found something new in this draft</p>
      <ul className="mt-1 space-y-1">
        {found.map((f) => (
          <li key={f.id}>{f.title}</li>
        ))}
      </ul>
    </Notice>
  );
}

const usual = { comment: "", timed: true, minutes: 5 };
const sent = (t: typeof usual) => ({ comment: t.comment || undefined, confirmMinutes: t.timed ? t.minutes : 0 });

function Terms({ value, onChange, placeholder, undo = "Automatic rollback (commit confirmed)" }: { value: typeof usual; onChange: (v: typeof usual) => void; placeholder: string; undo?: string }) {
  return (
    <>
        <div>
          <label htmlFor="comment" className="mb-2 block text-sm font-medium text-ink-2">
            Comment
          </label>
          <input id="comment" className="field" maxLength={500} value={value.comment} onChange={(e) => onChange({ ...value, comment: e.target.value })} placeholder={placeholder} />
        </div>
        <div>
          <div className="flex items-center gap-2.5">
            <Check aria-label={`${undo} unless I confirm`} checked={value.timed} onChange={(e) => onChange({ ...value, timed: e.target.checked })} />
            <span>
              {undo} unless confirmed within{" "}
              <input type="number" aria-label="Confirm timeout (minutes)" min={1} max={60} required={value.timed} disabled={!value.timed} className="field mx-1 inline-block w-16 px-2 py-1" value={value.minutes} onChange={(e) => onChange({ ...value, minutes: e.target.valueAsNumber })} /> minutes
            </span>
            <Help title="Commit confirmed" about={{ doc: "configuration#draft-commit-confirm", text: "Rolls back to the previous version automatically unless you confirm within this time. It restores your access if the change locks you out, for example through a wrong policy or address.\n\nThe default is 5 minutes, and 1 to 60 are possible." }} />
          </div>
        </div>
    </>
  );
}

function Review({ onClose }: { onClose: () => void }) {
  const draft = useWholeDraft();
  const [terms, setTerms] = useState(usual);
  // Commit what was reviewed, not what someone else changed meanwhile.
  const [seen, setSeen] = useState(draft.data);
  const commit = useAction(() => following(() => take(client.POST("/config/commit", { body: { revision: seen?.revision ?? 0, ...sent(terms) } }))));
  const discard = useAction(() => take(client.DELETE("/config/draft")));
  if (!seen) return null;
  const moved = draft.data && draft.data.revision !== seen.revision;
  return (
    <Dialog side title="Review and commit" onClose={onClose}>
      <form
        className="space-y-4"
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
        <Before changes={seen.changes} problems={seen.problems} missing={seen.missing} />
        {seen.changes.length > 0 && <LessSafe />}
        <Changes list={seen.changes} none="The draft has no changes." />
        {seen.deleteData && (
          <Notice tone="warn">
            Volumes and disks deleted permanently {terms.timed ? "once you confirm" : "with this commit"}: <strong>{seen.deleteData.join(", ")}</strong>
          </Notice>
        )}
        <Terms value={terms} onChange={setTerms} placeholder="What is this change for?" />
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

/** Commits an earlier version again, after showing what that changes now. */
export function GoBack({ version, onClose }: { version: number; onClose: () => void }) {
  const d = useQuery({ queryKey: ["version", version], queryFn: () => take(client.GET("/config/history/{version}", { params: { path: { version } } })), gcTime: 0 });
  const draft = useWholeDraft();
  const status = useStatus();
  const [terms, setTerms] = useState(usual);
  const restore = useAction(() => following(() => take(client.POST("/config/history/{version}/restore", { params: { path: { version } }, body: { revision: draft.data?.revision ?? 0, ...sent(terms) } }))));
  const load = useAction(() => take(client.POST("/config/draft/load", { body: { version } })));
  const failed = restore.error ?? load.error ?? d.error ?? draft.error;
  const to = d.data?.restore;
  const lost = draft.data?.changes ?? [];
  const waiting = status.data?.version.confirmBy !== undefined;
  const busy = restore.isPending || load.isPending;
  return (
    <Dialog side title={`Roll back to version ${version}`} onClose={onClose}>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          restore.mutate(undefined, { onSuccess: onClose });
        }}
      >
        {failed && <Notice tone="bad">{failed.message}</Notice>}
        {d.data && draft.data ? (
          <>
            <p className="text-soft">
              From {when(d.data.info.time)}, by {d.data.info.user}
              {d.data.info.comment && `: ${d.data.info.comment}`}. It becomes a new version, so you can also return to the one that runs now.
            </p>
            {waiting && <Notice tone="warn">The last commit still waits. Choose “Keep the change” or “Go back now” first.</Notice>}
            {lost.length > 0 && (
              <Notice tone="warn">
                <p className="font-semibold">
                  This drops {lost.length} uncommitted {lost.length === 1 ? "change" : "changes"}
                </p>
                <p className="mt-1">The draft is replaced. To keep your work, close this and commit it first.</p>
                <details className="mt-1">
                  <summary className="cursor-pointer">Show what is dropped</summary>
                  <div className="mt-2">
                    <Changes list={lost} none="" />
                  </div>
                </details>
              </Notice>
            )}
            {to ? (
              <>
                <Before changes={to.changes} problems={to.problems} missing={to.missing} />
                <div>
                  <h3 className="mb-2 text-sm font-medium text-ink-2">Configuration diff</h3>
                  <Changes list={to.changes} none="Nothing. This version is the same as the running one." />
                </div>
                <Terms value={terms} onChange={setTerms} placeholder={`Back to version ${version}`} undo="Return to the version that runs now" />
              </>
            ) : (
              <p className="text-soft">This version is running.</p>
            )}
            <div className="flex flex-wrap justify-between gap-2 border-t border-line pt-4">
              <Button disabled={busy || !to} onClick={() => load.mutate(undefined, { onSuccess: onClose })}>
                Load into draft instead
              </Button>
              <Button look="main" type="submit" disabled={busy || waiting || !to || to.changes.length === 0 || to.problems.length > 0}>
                {restore.isPending ? "Rolling back…" : lost.length > 0 ? "Discard draft and roll back" : "Roll back"}
              </Button>
            </div>
          </>
        ) : (
          !failed && <p className="text-soft">Loading…</p>
        )}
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
  const back = useAction(() => following(() => take(client.DELETE("/config/confirm"))));
  const until = status.data?.version.confirmBy;
  const n = draft.data?.changes.length ?? 0;
  const bad = draft.data?.problems.length ?? 0;
  return (
    <>
      {until && (
        <div role="status" className="ml-auto flex flex-wrap items-center justify-end gap-x-3 gap-y-1.5">
          <p>
            <strong className="text-warn">Confirm the commit</strong> The previous version returns in <Countdown until={until} />.
            {draft.data?.deleteData && <> Confirming permanently deletes the data of {draft.data.deleteData.join(", ")}.</>}
            {(confirm.error ?? back.error) && <span className="ml-2 text-bad">{(confirm.error ?? back.error)?.message}</span>}
          </p>
          <div className={operate ? "flex gap-2" : "hidden"}>
            <Button disabled={back.isPending} onClick={() => back.mutate(undefined)}>
              Roll back now
            </Button>
            <Button look="main" disabled={confirm.isPending} onClick={() => confirm.mutate(undefined)}>
              Confirm commit
            </Button>
          </div>
        </div>
      )}
      {!until && n > 0 && (
        <div role="status" className="ml-auto flex flex-wrap items-center justify-end gap-x-3 gap-y-1.5">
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
