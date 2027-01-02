import { useQuery } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import { useContext, useState } from "react";
import { client, take, useAction, useRights } from "./api";
import { Making } from "./making";
import type { components } from "./schema";
import { live as onFirewall } from "./scope";
import { texts } from "./texts/data";
import { Button, bytes, Cell, Dialog, IconButton, Notice, Panel, Pick, Table } from "./ui";

type Data = components["schemas"]["ContainerData"];

const sum = (l: Data[], key: "bytes" | "usedBytes") => l.reduce((n, d) => n + d[key], 0);

/** Such as 53.7 GB provisioned, 4.6 GB used. */
export const sizeOf = (l: Data[]) => `${bytes(sum(l, "bytes"))} provisioned, ${bytes(sum(l, "usedBytes"))} used`;

/** Whether the data goes with what is deleted. */
export function KeepOrErase({ data, backups, erase, onChange }: { data: Data[]; backups: number; erase: boolean; onChange: (erase: boolean) => void }) {
  if (!data.length) return <p className="text-soft">It has no data on this firewall.</p>;
  return (
    <div className="space-y-2">
      <Pick
        label={`Volumes and disks (${sizeOf(data)})`}
        value={erase ? "erase" : "keep"}
        options={[
          { value: "erase", label: "Delete permanently", help: texts.erase },
          { value: "keep", label: "Keep as orphaned volumes", help: texts.keep },
        ]}
        onChange={(v) => onChange(v === "erase")}
      />
      {erase && (
        <Notice tone="warn">
          Once the commit is confirmed, rolling back to an earlier version no longer restores this data.{" "}
          {backups > 0 ? `${backups} ${backups === 1 ? "backup" : "backups"} at the destination stay.` : "There is no backup of it."}
        </Notice>
      )}
    </div>
  );
}

/** What deleted containers and virtual machines left, if anything. */
export function Orphaned() {
  const { operate } = useRights();
  const making = useContext(Making);
  const { data, error } = useQuery({ queryKey: ["container-data"], queryFn: () => take(client.GET("/status/container-data")), refetchInterval: 30000, enabled: onFirewall });
  const erase = useAction((d: Data) => take(client.DELETE("/status/container-data/{name}", { params: { path: { name: d.name }, query: { part: d.part } } })));
  const [asked, setAsked] = useState<Data | null>(null);
  const left = (data ?? []).filter((d) => !d.inUse);
  const title = (d: Data) => (d.part ? `${d.name} ${d.part}` : d.name);
  if (making) return null; // only a dialog of the page is open
  if (error) return <Notice tone="bad">{error.message}</Notice>;
  if (!left.length && !asked) return null;
  return (
    <>
      {left.length > 0 && (
        <Panel title="Orphaned volumes" about={texts.orphaned}>
          <Table head={["Name", "Type", "Provisioned", "Used", ""]} empty="" sorts>
            {left.map((d) => (
              <tr key={title(d)}>
                <Cell>
                  {d.name}
                  {d.part && <span className="ml-2 font-mono text-xs text-soft">{d.part}</span>}
                </Cell>
                <Cell>{d.machine ? "Virtual machine" : "Container"}</Cell>
                <Cell className="tabular-nums" sort={d.bytes}>{bytes(d.bytes)}</Cell>
                <Cell className="tabular-nums" sort={d.usedBytes}>{bytes(d.usedBytes)}</Cell>
                <Cell className="w-0 py-1">
                  {operate && (
                    <IconButton
                      label={`Delete the data of ${title(d)}`}
                      onClick={() => {
                        erase.reset();
                        setAsked(d);
                      }}
                    >
                      <Trash2 size={16} />
                    </IconButton>
                  )}
                </Cell>
              </tr>
            ))}
          </Table>
        </Panel>
      )}
      {asked && (
        <Dialog title={`Delete the data of ${title(asked)}?`} onClose={() => setAsked(null)}>
          <div className="space-y-4 text-sm">
            {erase.error && <Notice tone="bad">{erase.error.message}</Notice>}
            <p>{sizeOf([asked])}. It is deleted at once, without a commit, and cannot be undone.</p>
            <div className="flex justify-end gap-2 border-t border-line pt-4">
              <Button onClick={() => setAsked(null)}>Cancel</Button>
              <Button look="danger" disabled={erase.isPending} onClick={() => erase.mutate(asked, { onSuccess: () => setAsked(null) })}>
                Delete permanently
              </Button>
            </div>
          </div>
        </Dialog>
      )}
    </>
  );
}
