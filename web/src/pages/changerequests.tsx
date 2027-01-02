import { useQuery } from "@tanstack/react-query";
import { GitPullRequestArrow } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { client, take, useAction, useRights } from "../api";
import { sensitive, Warnings } from "../assistant";
import { Changes } from "../commit";
import { Input } from "../form";
import type { components } from "../schema";
import { Button, Cell, Check, Dialog, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { texts } from "../texts/apikeys";

type Request = components["schemas"]["ChangeRequest"];

const useRequests = (enabled = true) => useQuery({ queryKey: ["change-requests"], queryFn: () => take(client.GET("/change-requests")), refetchInterval: 15000, enabled });
const by = (r: Request) => (r.token ? `${r.user}, API key ${r.token}` : r.user);
const tones = { open: "warn", applied: "good", rejected: "bad", withdrawn: "plain" } as const;

const State = ({ of }: { of: Request }) => (of.outdated ? <Tag tone="bad">outdated</Tag> : <Tag tone={tones[of.state]}>{of.state}</Tag>);

function Review({ of, onClose }: { of: Request; onClose: () => void }) {
  const { operate, manage } = useRights();
  const touches = of.touches ?? [];
  const [timed, setTimed] = useState(true);
  const [looked, setLooked] = useState(touches.length === 0);
  const [reason, setReason] = useState("");
  const path = { id: of.id };
  const apply = useAction(() => take(client.POST("/change-requests/{id}/apply", { params: { path }, body: { confirmMinutes: timed ? 5 : 0 } })));
  const reject = useAction(() => take(client.POST("/change-requests/{id}/reject", { params: { path }, body: { reason: reason.trim() || undefined } })));
  const error = apply.error ?? reject.error;
  const may = operate && (manage || !touches.includes("access"));
  return (
    <Dialog side title={`Change request ${of.id}`} onClose={onClose}>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          apply.mutate(undefined, { onSuccess: onClose });
        }}
      >
        {error && <Notice tone="bad">{error.message}</Notice>}
        <div>
          <div className="flex flex-wrap items-center gap-2"><h3 className="font-semibold break-words">{of.title}</h3><State of={of} /></div>
          <p className="text-sm text-soft">{by(of)}, {when(of.created)}</p>
        </div>
        {of.reason && <p className="break-words whitespace-pre-wrap">{of.reason}</p>}
        <Warnings list={of.warnings} />
        <Changes list={of.changes} none="Nothing changes." />
        <details>
          <summary className="cursor-pointer text-sm font-medium">CLI commands</summary>
          <pre className="mt-2 overflow-x-auto rounded-md bg-raised p-3 text-xs">{of.commands.join("\n")}</pre>
        </details>
        {of.state !== "open" ? (
          <p className="text-sm text-soft">{of.state}{of.decidedBy && ` by ${of.decidedBy}`}{of.decided && `, ${when(of.decided)}`}{of.version !== undefined && `, version ${of.version}`}{of.answer && `: ${of.answer}`}</p>
        ) : of.outdated ? (
          <Notice tone="warn">The running configuration changed since, so this can no longer be applied as shown.</Notice>
        ) : (
          <>
            {touches.length > 0 && (
              <Notice tone="bad">
                <p className="mb-2 font-semibold">This changes {touches.map((t) => sensitive[t]).join(" and ")}</p>
                <Check checked={looked} onChange={(e) => setLooked(e.target.checked)}>I read the changes above and want them</Check>
              </Notice>
            )}
            <Check checked={timed} onChange={(e) => setTimed(e.target.checked)}>Roll back unless confirmed within 5 minutes</Check>
          </>
        )}
        {of.state === "open" && operate && (
          <>
            <Input field={{ key: "reason", label: "Reason for rejecting", help: texts.reject }} item={{ reason }} config={{} as never} onChange={(v) => setReason(String(v ?? ""))} />
            <div className="flex justify-end gap-2 border-t border-line pt-4">
              <Button look="danger" className="mr-auto" disabled={reject.isPending} onClick={() => reject.mutate(undefined, { onSuccess: onClose })}>Reject</Button>
              <Button onClick={onClose}>Cancel</Button>
              <Button look="main" type="submit" disabled={!may || !looked || of.outdated || apply.isPending}>Commit</Button>
            </div>
          </>
        )}
      </form>
    </Dialog>
  );
}

export function ChangeRequests() {
  const { data, error } = useRequests();
  const [open, setOpen] = useState<number | null>(null);
  const shown = data?.find((r) => r.id === open);
  return (
    <>
      <PageHead title="Change requests" />
      <Panel>
        {error && <div className="p-4"><Notice tone="bad">{error.message}</Notice></div>}
        <Table sorts head={["Number", "Title", "Requested by", "Created", "State", "Changes", "Decided by"]} empty="No change requests. API keys whose changes need approval create them.">
          {(data ?? []).map((r) => (
            <tr key={r.id}>
              <Cell>{r.id}</Cell>
              <Cell>
                <button className="mr-2 text-left font-medium text-link" onClick={() => setOpen(r.id)}>{r.title}</button>
                {r.state === "open" && r.touches?.map((t) => <Tag key={t} tone="bad">{sensitive[t]}</Tag>)}
              </Cell>
              <Cell>{by(r)}</Cell>
              <Cell sort={r.created}>{when(r.created)}</Cell>
              <Cell sort={r.state}><State of={r} /></Cell>
              <Cell>{r.changes.length}</Cell>
              <Cell>{r.decidedBy ?? "—"}</Cell>
            </tr>
          ))}
        </Table>
      </Panel>
      {shown && <Review of={shown} onClose={() => setOpen(null)} />}
    </>
  );
}

/** In the bar at the top, while something waits for approval. */
export function Waiting() {
  const { operate } = useRights();
  const n = useRequests(operate).data?.filter((r) => r.state === "open" && !r.outdated).length ?? 0;
  if (!operate || !n) return null;
  return (
    <Link to="/change-requests" aria-label={n === 1 ? "1 change request" : `${n} change requests`} className="flex items-center gap-1.5 text-sm whitespace-nowrap text-warn">
      <GitPullRequestArrow size={16} className="shrink-0" /> {n}<span className="max-2xl:hidden">{n === 1 ? "change request" : "change requests"}</span>
    </Link>
  );
}
