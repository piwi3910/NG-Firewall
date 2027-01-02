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
import { addressObjects, names } from "./collections";
import { Section } from "./system";
import { texts } from "../texts/blocked";

const settings: Field[] = [
  { key: "zones", label: "External zones", type: "list", only: true, options: names("zones"), help: texts.zones },
  {
    key: "reasons",
    label: "Triggers",
    type: "list",
    only: true,
    options: () => [
      { value: "sign-in", label: "sign-in: repeated failed admin logins (brute force)" },
      { value: "attack", label: "attack: IPS event of severity major or critical" },
    ],
    help: texts.reasons,
  },
  { key: "minutes", label: "Block duration (minutes)", help: texts.minutes, type: "number", placeholder: "60" },
  { key: "exceptions", label: "Allowlist", type: "list", only: true, options: addressObjects, help: texts.exceptions },
];

const fields: Field[] = [
  { key: "address", label: "Source address", help: texts.address, placeholder: "203.0.113.5" },
  { key: "minutes", label: "Minutes", type: "number", help: texts.minutes2 },
  { key: "text", label: "Reason", help: texts.text },
];

function Add({ config, onClose }: { config: Config; onClose: () => void }) {
  const [item, setItem] = useState<Item>({});
  const add = useAction((body: components["schemas"]["QuarantineRequest"]) => take(client.POST("/status/blocked", { body })));
  return (
    <Dialog title="Block source address" onClose={onClose}>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate(item as components["schemas"]["QuarantineRequest"], { onSuccess: onClose });
        }}
      >
        {add.error && <Notice tone="bad">{add.error.message}</Notice>}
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
        <Panel title="Blocked sources" className="mb-4">
          <Table sorts head={["Source address", "Reason", "Since", "Expires", ""]} empty="No sender is blocked.">
            {s.data.senders.map((x) => (
              <tr key={`${x.address} ${x.policy ?? ""}`}>
                <Cell className="font-mono">{x.address}</Cell>
                <Cell>
                  <p className="max-w-md">{x.text}</p>
                  {x.by && <p className="text-xs text-soft">by {x.by}</p>}
                  {x.policy && <p className="text-xs text-soft">New connections only</p>}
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
                <Plus className="size-4" /> Block source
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
      <PageHead title="Automatic blocklist" about={texts.automaticBlocklist} />
      <Feature
        title="Block attacking sources"
        part="blockAttackers"
        value={config.blockAttackers?.enabled ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: texts.off },
          { value: "on", label: "On", about: texts.on },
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
