import { useState } from "react";
import { type Config, samePath, useDraft, useEdit, useRights } from "../api";
import { type Field, Input, type Item } from "../form";
import { scope } from "../scope";
import { Button, Notice, PageHead, Panel } from "../ui";

type Part = { key: "system" | "dns" | "ntp" | "acme"; title: string; fields: Field[] };

const sections: Part[] = [
  {
    key: "system",
    title: "Firewall",
    fields: [
      { key: "hostname", label: "Host name" },
      {
        key: "certificate",
        label: "Certificate of the web interface",
        type: "choice",
        none: "Made by the firewall itself",
        options: (c) => (c.certificates ?? []).map((x) => ({ value: x.name })),
        help: "Browsers warn about a certificate that the firewall made itself. Add your own on the page Certificates",
      },
    ],
  },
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

/** Edits one section of the draft that is not a list. */
export function Section({ part, config }: { part: Part; config: Config }) {
  const { data } = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const [item, setItem] = useState<Item | null>(null);
  const now = item ?? ((config[part.key] ?? {}) as Item);
  return (
    <Panel title={part.title}>
      <form
        className="space-y-5 p-5"
        onSubmit={async (e) => {
          e.preventDefault();
          const kept = Object.fromEntries(Object.entries(now).filter(([k, v]) => (v !== "" && v !== undefined) || k === "hostname"));
          await edit.mutateAsync((c) => Object.assign(c, { [part.key]: kept })).then(() => setItem(null), () => {});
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
          <Button look="main" type="submit" disabled={!item || !operate || edit.isPending}>
            Save to draft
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
        {sections.filter((s) => scope.kind !== "shared" || s.key !== "system").map((s) => (
          <Section key={s.key} part={s} config={data.config} />
        ))}
      </div>
    </>
  );
}
