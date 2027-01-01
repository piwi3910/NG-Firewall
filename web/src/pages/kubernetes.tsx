import { useState } from "react";
import { client, take, useAction, useDraft, useRights } from "../api";
import { type Field, Input, type Item } from "../form";
import { making } from "../making";
import { certificates } from "../objects";
import type { components } from "../schema";
import { Button, Dialog, Notice, Panel } from "../ui";
import { names } from "./collections";

type Result = components["schemas"]["KubernetesResult"];

const fields: Field[] = [
  { key: "text", label: "File", type: "file", placeholder: "apiVersion: apps/v1\nkind: Deployment\n...", help: "In YAML. It can have several parts with --- between them" },
  { key: "from", label: "Who may use what it offers", type: "list", only: true, options: names("zones"), help: "Zones that reach its services of the type LoadBalancer and its ingresses. A policy is added for each" },
  { key: "certificate", label: "Certificate", type: "choice", none: "The one with the name of the ingress", options: certificates, help: "For its ingresses" },
  {
    key: "interface",
    label: "Bridge",
    type: "choice",
    none: "The network for apps",
    options: making((c) => c.interfaces.filter((i) => i.type === "bridge" && i.mode === "static").map((i) => ({ value: i.name })), { kind: "interfaces", with: { type: "bridge", mode: "static" } }),
  },
];

function Apply({ onClose }: { onClose: () => void }) {
  const draft = useDraft();
  const [item, setItem] = useState<Item>({ text: "", from: [] });
  const [done, setDone] = useState<Result | null>(null);
  const [removed, setRemoved] = useState(false);
  const apply = useAction((remove: boolean) =>
    take(
      client.POST("/kubernetes-files", {
        body: { text: String(item.text ?? ""), from: item.from as string[], certificate: (item.certificate as string) || undefined, interface: (item.interface as string) || undefined, remove: remove || undefined },
      }),
    ),
  );
  if (!draft.data) return null;
  const send = (remove: boolean) =>
    apply.mutate(remove, {
      onSuccess: (r) => {
        setRemoved(remove);
        setDone(r);
      },
    });
  if (done) {
    return (
      <Dialog title={removed ? "Removed from the draft" : "The file is in the draft"} onClose={onClose}>
        <div className="space-y-4 text-sm">
          <p>{removed ? "What the file made goes when you commit the draft." : `Commit the draft to download and start ${done.containers.join(", ")}.`}</p>
          {done.offered.length > 0 && (
            <div>
              <p>Then reach it at:</p>
              <ul className="mt-1 list-disc space-y-1 pl-5 font-mono text-xs break-all">
                {done.offered.map((o) => (
                  <li key={o}>{o}</li>
                ))}
              </ul>
            </div>
          )}
          {done.notes.map((n) => (
            <p key={n} className="text-soft">
              {n}
            </p>
          ))}
          <div className="flex justify-end border-t border-line pt-5">
            <Button look="main" onClick={onClose}>
              Close
            </Button>
          </div>
        </div>
      </Dialog>
    );
  }
  const empty = !String(item.text ?? "").trim();
  return (
    <Dialog title="Kubernetes file" onClose={onClose}>
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          send(false);
        }}
      >
        {apply.error && (
          <Notice tone="bad">
            <span className="whitespace-pre-line">{apply.error.message}</span>
          </Notice>
        )}
        {fields.map((f) => (
          <Input key={f.key} field={f} item={item} config={draft.data.config} onChange={(v) => setItem((i) => ({ ...i, [f.key]: v }))} />
        ))}
        <div className="flex flex-wrap justify-end gap-2 border-t border-line pt-5">
          <Button onClick={onClose}>Cancel</Button>
          <Button disabled={apply.isPending || empty} onClick={() => send(true)}>
            Remove what it made
          </Button>
          <Button look="main" type="submit" disabled={apply.isPending || empty}>
            Add to draft
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** Takes a file that was written for any Kubernetes. */
export function KubernetesFile() {
  const { operate } = useRights();
  const [open, setOpen] = useState(false);
  return (
    <Panel title="Kubernetes file">
      <div className="flex flex-wrap items-center justify-between gap-3 p-4 text-sm">
        <p className="max-w-prose text-soft">Makes containers of a file that was written for Kubernetes. Its services use the load balancer of this firewall, and its ingresses the reverse proxy.</p>
        {operate && <Button onClick={() => setOpen(true)}>Use a Kubernetes file</Button>}
      </div>
      {open && <Apply onClose={() => setOpen(false)} />}
    </Panel>
  );
}
