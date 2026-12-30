import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { client, take, useAction, useHistory, useRights } from "../api";
import { Changes } from "../commit";
import { Button, Cell, Dialog, Notice, PageHead, Panel, Table, Tag, when } from "../ui";

function Detail({ version, onClose }: { version: number; onClose: () => void }) {
  const d = useQuery({ queryKey: ["version", version], queryFn: () => take(client.GET("/config/history/{version}", { params: { path: { version } } })) });
  const { operate } = useRights();
  const load = useAction(() => take(client.POST("/config/draft/load", { body: { version } })));
  return (
    <Dialog side title={`Version ${version}`} onClose={onClose}>
      {d.data ? (
        <div className="space-y-4">
          <p className="text-soft">
            {d.data.info.user}, {when(d.data.info.time)}
          </p>
          {d.data.info.comment && <p>{d.data.info.comment}</p>}
          {load.error && <Notice tone="bad">{load.error.message}</Notice>}
          <Changes list={d.data.changes} none="This version has no recorded changes." />
          {operate && !d.data.info.current && (
            <div className="space-y-2 border-t border-line pt-4">
              <p className="text-soft">Loading this version replaces the draft. Nothing changes until you commit it.</p>
              <Button look="main" disabled={load.isPending} onClick={() => load.mutate(undefined, { onSuccess: onClose })}>
                Load into draft
              </Button>
            </div>
          )}
        </div>
      ) : (
        <p className="text-soft">{d.error?.message ?? "Loading…"}</p>
      )}
    </Dialog>
  );
}

export function History() {
  const h = useHistory();
  const [open, setOpen] = useState<number | null>(null);
  return (
    <>
      <PageHead title="History" about="Every committed version. Load one into the draft to go back to it." />
      {h.error && <Notice tone="bad">{h.error.message}</Notice>}
      <Panel>
        <Table head={["Version", "Time", "User", "Comment", ""]} empty="Nothing committed yet.">
          {(h.data ?? []).map((v) => (
            <tr key={v.version}>
              <Cell>
                <span className="mr-2 font-medium tabular-nums">{v.version}</span>
                {v.current && <Tag tone={v.confirmBy ? "warn" : "good"}>{v.confirmBy ? "waiting for confirmation" : "running"}</Tag>}
              </Cell>
              <Cell className="whitespace-nowrap">{when(v.time)}</Cell>
              <Cell>{v.user}</Cell>
              <Cell>{v.comment}</Cell>
              <Cell className="w-0 py-1">
                <Button look="quiet" onClick={() => setOpen(v.version)}>
                  View
                </Button>
              </Cell>
            </tr>
          ))}
        </Table>
      </Panel>
      {open !== null && <Detail version={open} onClose={() => setOpen(null)} />}
    </>
  );
}
