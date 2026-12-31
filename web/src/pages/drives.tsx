import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { client, take, useAction, useRights } from "../api";
import type { components } from "../schema";
import { bytes, Button, Cell, Dialog, Notice, PageHead, Panel, Table, Tag } from "../ui";

type Drive = components["schemas"]["Drive"];
type Status = components["schemas"]["DriveStatus"];

const states: Record<Drive["state"], { label: string; tone: "good" | "warn" | "bad" | "plain" }> = {
  system: { label: "in use", tone: "good" },
  good: { label: "mirrored", tone: "good" },
  rebuilding: { label: "being filled", tone: "warn" },
  failed: { label: "failed", tone: "bad" },
  missing: { label: "missing", tone: "bad" },
  free: { label: "free", tone: "plain" },
  unusable: { label: "cannot be used", tone: "plain" },
};

const steps: Record<NonNullable<Status["job"]>["step"], string> = {
  copying: "Copying the system to the new drive. Traffic goes on meanwhile. The firewall restarts when this is done.",
  restarting: "Restarting from the new drive. This page works again in a few minutes.",
  "moving-data": "Moving logs and data to the mirror. Traffic goes on meanwhile.",
  adding: "Adding the drive to the mirror.",
  removing: "Taking the drive out of the mirror.",
};

function Summary({ s }: { s: Status }) {
  switch (s.state) {
    case "mirrored":
      return <Notice tone="good">Everything is on every drive of the mirror. If one fails, the firewall goes on with the others.</Notice>;
    case "rebuilding":
      return <Notice tone="warn">A drive is being filled. Until it is done, do not unplug the others.</Notice>;
    case "preparing":
      return <Notice tone="warn">The drives are being mirrored. Until that is done, everything is on one drive.</Notice>;
    case "degraded":
      return <Notice tone="bad">A drive failed or is missing. The firewall works, but there is no second copy to rely on. Replace the drive, then choose “Add to the mirror” for the new one.</Notice>;
    default:
      return <Notice tone="warn">Everything is on one drive. With a second one of the same size or larger, the firewall goes on when one fails.</Notice>;
  }
}

export function Drives() {
  const { manage } = useRights();
  const live = useQuery({ queryKey: ["drives"], queryFn: () => take(client.GET("/status/drives")), refetchInterval: 3000 });
  const mirror = useAction((drive: string) => take(client.POST("/drives/mirror", { body: { drive } })));
  const remove = useAction((drive: string) => take(client.POST("/drives/remove", { body: { drive } })));
  const [asked, setAsked] = useState<{ drive: Drive; add: boolean } | null>(null);
  const s = live.data;
  const busy = mirror.isPending || remove.isPending || (s?.job && !s.job.error) || s?.state === "preparing";
  const failed = mirror.error ?? remove.error;
  const single = s?.state === "single";
  const members = s?.drives.filter((d) => ["good", "rebuilding", "failed", "missing"].includes(d.state)) ?? [];
  const ask = (drive: Drive, add: boolean) => {
    mirror.reset();
    remove.reset();
    setAsked({ drive, add });
  };
  return (
    <>
      <PageHead title="Drives" about="Keep everything on two or more drives, so that the firewall survives when one of them fails." />
      <div className="space-y-5">
        {live.error && s?.job?.step !== "restarting" && <Notice tone="bad">{live.error.message}</Notice>}
        {failed && <Notice tone="bad">{failed.message}</Notice>}
        {s?.job && !s.job.error && <Notice tone="warn">{steps[s.job.step]}</Notice>}
        {s?.job?.error && <Notice tone="bad">This did not work. {s.job.error}</Notice>}
        {s?.undone && <Notice tone="bad">The firewall did not start from the new drive, so it runs from the first one again. {s.undone}</Notice>}
        {s && !s.supported && <Notice tone="warn">{s.reason}</Notice>}
        {s?.supported && !s.job && <Summary s={s} />}
        {(!s || s.supported) && (
          <Panel title="Drives in this firewall">
            <Table head={["Drive", "Size", "Model", "Serial number", "State", ""]} empty={s ? "No drives" : "Loading…"}>
              {(s?.drives ?? []).map((d, i) => (
                <tr key={d.name + i}>
                  <Cell className="font-mono text-xs">{d.state === "missing" ? "—" : d.name}</Cell>
                  <Cell>{d.size ? bytes(d.size) : "—"}</Cell>
                  <Cell>{d.model ?? "—"}</Cell>
                  <Cell className="font-mono text-xs">{d.serial ?? "—"}</Cell>
                  <Cell>
                    <Tag tone={states[d.state].tone}>
                      {states[d.state].label}
                      {d.percent !== undefined && `, ${d.percent} %`}
                    </Tag>
                    {d.reason && <p className="mt-1 text-xs text-soft">{d.reason}</p>}
                  </Cell>
                  <Cell className="text-right">
                    {(d.state === "free" || d.state === "failed") && (
                      <Button look={d.state === "free" ? "main" : "plain"} disabled={!manage || !!busy} onClick={() => ask(d, true)}>
                        {single ? "Mirror to this drive" : d.state === "failed" ? "Add it again" : "Add to the mirror"}
                      </Button>
                    )}{" "}
                    {members.length > 1 && members.includes(d) && (
                      <Button disabled={!manage || !!busy} onClick={() => ask(d, false)}>
                        {d.state === "missing" ? "Forget it" : "Take out"}
                      </Button>
                    )}
                  </Cell>
                </tr>
              ))}
            </Table>
          </Panel>
        )}
      </div>
      {asked && (
        <Dialog
          title={asked.drive.state === "missing" ? "Forget the missing drives?" : asked.add ? `Erase ${asked.drive.name} and use it?` : `Take out ${asked.drive.name}?`}
          onClose={() => setAsked(null)}
        >
          <div className="space-y-4 text-sm">
            {asked.drive.state !== "missing" && (
              <p>
                <strong>Everything on this drive is erased:</strong> {asked.drive.name}, {[asked.drive.model, asked.drive.size && bytes(asked.drive.size)].filter(Boolean).join(", ")}.
                {asked.drive.used && " There is something on it now."}
              </p>
            )}
            {asked.add && single && (
              <>
                <p>The firewall copies itself to this drive and then restarts once. Nobody has a connection while it restarts, which usually takes one or two minutes.</p>
                <p>If something that works now does not work afterwards, it returns to the first drive by itself. Changes to the configuration are not possible in the last moments before the restart.</p>
              </>
            )}
            {asked.add && !single && <p>The drive is filled while the firewall works. No restart is needed.</p>}
            {!asked.add && <p>The firewall goes on with the other drives. Unplug this one once it no longer shows as part of the mirror.</p>}
            <div className="flex justify-end gap-2">
              <Button onClick={() => setAsked(null)}>Cancel</Button>
              <Button
                look={asked.drive.state === "missing" ? "main" : "danger"}
                onClick={() => {
                  (asked.add ? mirror : remove).mutate(asked.drive.name);
                  setAsked(null);
                }}
              >
                {asked.drive.state === "missing" ? "Forget" : asked.add ? "Erase and use" : "Take out and erase"}
              </Button>
            </div>
          </div>
        </Dialog>
      )}
    </>
  );
}
