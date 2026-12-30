import { useState } from "react";
import { type Config, client, samePath, take, useAction, useDraft, useEdit } from "../api";
import { type Field, Input, type Item } from "../form";
import { Button, Notice, PageHead, Panel } from "../ui";

type Part = { key: "system" | "dns" | "ntp" | "ips"; title: string; fields: Field[] };

const sections: Part[] = [
  { key: "system", title: "Firewall", fields: [{ key: "hostname", label: "Host name" }] },
  {
    key: "dns",
    title: "DNS",
    fields: [
      { key: "forwarders", label: "Forward to", type: "list", placeholder: "9.9.9.9", help: "Servers that answer names this firewall does not know" },
      { key: "domain", label: "Local domain", placeholder: "home.arpa" },
      {
        key: "hosts",
        label: "Own names",
        type: "items",
        help: "The firewall answers these itself",
        fields: [
          { key: "name", label: "Name" },
          { key: "address", label: "Address" },
        ],
      },
    ],
  },
  { key: "ntp", title: "Time", fields: [{ key: "servers", label: "Time servers", type: "list", placeholder: "pool.ntp.org", help: "Zones with ntp access can use this firewall as their time server" }] },
];

/** Edits some settings of one part of the configuration. */
export function Section({ part, config, look = "main" }: { part: Part; config: Config; look?: "main" | "plain" }) {
  const { data } = useDraft();
  const edit = useEdit();
  const [item, setItem] = useState<Item | null>(null);
  const now = item ?? ((config[part.key] ?? {}) as Item);
  return (
    <Panel title={part.title}>
      <form
        className="space-y-5 p-5"
        onSubmit={async (e) => {
          e.preventDefault();
          const kept = Object.fromEntries(Object.entries(now).filter(([k, v]) => v !== "" || k === "hostname"));
          // Other settings of this part may have changed in the meantime.
          const own = (c: Config) => Object.fromEntries(Object.entries(c[part.key] ?? {}).filter(([k]) => !part.fields.some((f) => f.key === k)));
          const mine = Object.fromEntries(Object.entries(kept).filter(([k]) => part.fields.some((f) => f.key === k)));
          await edit.mutateAsync((c) => Object.assign(c, { [part.key]: { ...own(c), ...mine } })).then(() => setItem(null), () => {});
        }}
      >
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        {part.fields.map((f) => (
          <Input
            key={f.key}
            field={f}
            item={now}
            config={config}
            onChange={(v) => setItem({ ...now, [f.key]: v })}
            problems={data?.problems.filter((p) => samePath(p.path, [part.key, f.key])).map((p) => p.message)}
          />
        ))}
        <div className="flex justify-end gap-2">
          {item && <Button onClick={() => setItem(null)}>Undo</Button>}
          <Button look={look} type="submit" disabled={!item || edit.isPending}>
            Save to draft
          </Button>
        </div>
      </form>
    </Panel>
  );
}

function Password() {
  const [item, setItem] = useState<Item>({});
  const [done, setDone] = useState(false);
  const change = useAction(() => take(client.POST("/password", { body: { current: String(item.current ?? ""), new: String(item.new ?? "") } })));
  const differ = item.new !== item.again;
  const fields: Field[] = [
    { key: "current", label: "Current password", type: "password" },
    { key: "new", label: "New password", type: "password", help: "At least 10 characters" },
    { key: "again", label: "Repeat the new password", type: "password" },
  ];
  return (
    <Panel title="Your password">
      <form
        className="space-y-5 p-5"
        onSubmit={(e) => {
          e.preventDefault();
          change.mutate(undefined, { onSuccess: () => (setItem({}), setDone(true)) });
        }}
      >
        {change.error && <Notice tone="bad">{change.error.message}</Notice>}
        {done && <Notice tone="good">Password changed. Other sessions are signed out.</Notice>}
        {fields.map((f) => (
          <Input key={f.key} field={f} item={item} config={{} as Config} onChange={(v) => (setDone(false), setItem({ ...item, [f.key]: v }))} problems={f.key === "again" && item.again && differ ? ["The passwords differ"] : []} />
        ))}
        <div className="flex justify-end">
          <Button look="main" type="submit" disabled={!item.current || !item.new || differ || change.isPending}>
            Change password
          </Button>
        </div>
      </form>
    </Panel>
  );
}

export function System() {
  const { data, error } = useDraft();
  if (!data) return <p className="text-soft">{error?.message ?? "Loading…"}</p>;
  return (
    <>
      <PageHead title="System" about="DNS, time and settings of the firewall itself." />
      <div className="grid items-start gap-5 xl:grid-cols-2">
        {sections.map((s) => (
          <Section key={s.key} part={s} config={data.config} />
        ))}
        <Password />
      </div>
    </>
  );
}
