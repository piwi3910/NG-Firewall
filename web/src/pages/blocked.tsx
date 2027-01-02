import { useQuery } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { useState } from "react";
import { client, type Config, take, useAction, useDraft, useRights } from "../api";
import { Feature, turn } from "../feature";
import { type Field, Input, type Item } from "../form";
import { outsideZones } from "../objects";
import type { components } from "../schema";
import { live as onFirewall, scope } from "../scope";
import { Button, Cell, Dialog, Notice, PageHead, Panel, Table, when } from "../ui";
import { names } from "./collections";
import { Section } from "./system";

const settings: Field[] = [
  { key: "zones", label: "Zones where the internet comes in", type: "list", only: true, options: names("zones"), help: "Senders in other zones are never blocked here" },
  {
    key: "reasons",
    label: "What blocks a sender",
    type: "list",
    only: true,
    options: () => [
      { value: "sign-in", label: "sign-in: repeated failed sign-ins to the firewall" },
      { value: "attack", label: "attack: intrusion prevention finds a major or critical one" },
    ],
    help: "Empty means sign-in",
  },
  { key: "minutes", label: "Minutes after the last time", type: "number", placeholder: "60" },
  { key: "exceptions", label: "Never blocked", type: "list", only: true, options: names("addresses"), help: "Address objects, such as your office" },
];

const fields: Field[] = [
  { key: "address", label: "Address of the sender", placeholder: "203.0.113.5" },
  { key: "minutes", label: "Minutes", type: "number", help: "Empty means the time in the settings" },
  { key: "text", label: "Why" },
];

function Add({ config, onClose }: { config: Config; onClose: () => void }) {
  const [item, setItem] = useState<Item>({});
  const add = useAction((body: components["schemas"]["QuarantineRequest"]) => take(client.POST("/status/blocked", { body })));
  return (
    <Dialog title="Block a sender" onClose={onClose}>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate(item as components["schemas"]["QuarantineRequest"], { onSuccess: onClose });
        }}
      >
        {add.error && <Notice tone="bad">{add.error.message}</Notice>}
        <p className="text-sm text-soft">This works at once, without a commit. For good, use a policy that denies it.</p>
        {fields.map((f) => (
          <Input key={f.key} field={f} item={item} config={config} onChange={(v) => setItem({ ...item, [f.key]: v })} />
        ))}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" look="main" disabled={!item.address || add.isPending}>
            Block
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function Live({ config }: { config: Config }) {
  const s = useQuery({ queryKey: ["blocked"], queryFn: () => take(client.GET("/status/blocked")), refetchInterval: 5000, enabled: onFirewall });
  const unblock = useAction((address: string) => take(client.DELETE("/status/blocked", { params: { query: { address } } })));
  const { operate } = useRights();
  const [adding, setAdding] = useState(false);
  const error = s.error ?? unblock.error;
  return (
    <>
      {error && <Notice tone="bad">{error.message}</Notice>}
      {s.data && (s.data.enabled || s.data.senders.length > 0) && (
        <Panel title="Blocked now" className="mb-4">
          <Table sorts head={["Sender", "Why", "Since", "Until", ""]} empty="No sender is blocked.">
            {s.data.senders.map((x) => (
              <tr key={`${x.address} ${x.policy ?? ""}`}>
                <Cell className="font-mono">{x.address}</Cell>
                <Cell>
                  <p className="max-w-md">{x.text}</p>
                  {x.by && <p className="text-xs text-soft">by {x.by}</p>}
                  {x.policy && <p className="text-xs text-soft">Only new connections from its zone</p>}
                </Cell>
                <Cell sort={x.since} className="whitespace-nowrap">{when(x.since)}</Cell>
                <Cell sort={x.until} className="whitespace-nowrap">{when(x.until)}</Cell>
                <Cell className="w-0 py-1">
                  {operate && (
                    <Button aria-label={`Unblock ${x.address}`} disabled={unblock.isPending} onClick={() => unblock.mutate(x.address)}>
                      Unblock
                    </Button>
                  )}
                </Cell>
              </tr>
            ))}
          </Table>
          {operate && s.data.enabled && (
            <div className="border-t border-line px-4 py-3">
              <Button onClick={() => setAdding(true)}>
                <Plus className="size-4" /> Block sender
              </Button>
            </div>
          )}
        </Panel>
      )}
      {adding && <Add config={config} onClose={() => setAdding(false)} />}
    </>
  );
}

export function Blocked() {
  const draft = useDraft();
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  return (
    <>
      <PageHead title="Automatic blocks" about="Like fail2ban: whoever on the internet keeps guessing passwords or attacks is blocked for a while, for everything." />
      <Feature
        title="Block senders that try to get in"
        part="blockAttackers"
        value={config.blockAttackers?.enabled ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: "After repeated failed sign-ins, a sender only has to wait some minutes before it can try again." },
          { value: "on", label: "On", about: "Nothing gets through from the sender, whatever policies say, until its time is over." },
        ]}
        onChange={(c, v) => {
          turn(c, "blockAttackers", v === "on");
          // Where the firewall hides inside addresses is where the internet is.
          if (v === "on" && c.blockAttackers && !c.blockAttackers.zones?.length) c.blockAttackers.zones = [...outsideZones(c)];
        }}
      />
      {scope.kind !== "shared" && <Live config={config} />}
      <Section part={{ key: "blockAttackers", title: "Settings", fields: settings }} config={config} />
    </>
  );
}
