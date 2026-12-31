import { useState } from "react";
import { type Config, client, samePath, take, useAction, useDraft, useEdit, useRights } from "../api";
import { type Field, flatten, Input, type Item, unflatten } from "../form";
import { scope } from "../scope";
import { Button, Dialog, Notice, PageHead, Panel } from "../ui";
import { certificates, fixedObjects } from "../objects";

export type Part = { key: "system" | "dns" | "ntp" | "acme" | "mdns" | "igmpProxy" | "ips" | "assistant" | "decryption" | "dnsFilter" | "webFirewall" | "threatBlocking" | "updates" | "ups" | "nat64" | "bastion" | "radius" | "guestAccess" | "reporting"; title: string; about?: string; fields: Field[] };

// The one of this browser comes first.
const here = Intl.DateTimeFormat().resolvedOptions().timeZone;
const zones = [
  ...(here === "UTC" ? [] : [{ value: here, label: here.replaceAll("_", " "), group: "Of this browser" }]),
  ...Intl.supportedValuesOf("timeZone").filter((z) => z !== here).map((z) => ({ value: z, label: z.replaceAll("_", " "), group: z.split("/")[0] })),
];

const keyboards: Record<NonNullable<Config["system"]["keyboard"]>, string> = {
  us: "English (US)",
  "us-intl": "English (US, international)",
  "us-dvorak": "English (Dvorak)",
  "us-colemak": "English (Colemak)",
  gb: "English (UK)",
  ie: "Irish",
  za: "English (South Africa)",
  be: "Belgian",
  nl: "Dutch",
  fr: "French",
  "fr-latin9": "French (Latin-9)",
  "fr-bepo": "French (BÉPO)",
  ca: "French (Canada)",
  "ch-fr": "French (Switzerland)",
  de: "German",
  at: "German (Austria)",
  ch: "German (Switzerland)",
  it: "Italian",
  es: "Spanish",
  "es-cat": "Catalan",
  latam: "Spanish (Latin America)",
  pt: "Portuguese",
  br: "Portuguese (Brazil)",
  dk: "Danish",
  no: "Norwegian",
  se: "Swedish",
  fi: "Finnish",
  is: "Icelandic",
  fo: "Faroese",
  ee: "Estonian",
  lv: "Latvian",
  lt: "Lithuanian",
  pl: "Polish",
  cz: "Czech",
  sk: "Slovak",
  hu: "Hungarian",
  si: "Slovenian",
  hr: "Croatian",
  ba: "Bosnian",
  me: "Montenegrin",
  "rs-latin": "Serbian (Latin)",
  ro: "Romanian",
  al: "Albanian",
  mt: "Maltese",
  tr: "Turkish",
  vn: "Vietnamese",
  jp: "Japanese",
  epo: "Esperanto",
};

const sections: Part[] = [
  {
    key: "system",
    title: "Firewall",
    fields: [
      { key: "hostname", label: "Host name" },
      {
        key: "timezone",
        label: "Time zone",
        type: "choice",
        none: "UTC",
        options: () => zones,
        help: "Schedules and the times in the log follow it",
      },
      {
        key: "keyboard",
        label: "Keyboard",
        type: "choice",
        none: "As chosen in the installer",
        options: () => Object.entries(keyboards).map(([value, label]) => ({ value, label })),
        help: "For a keyboard connected to the firewall itself",
      },
      {
        key: "certificate",
        label: "Certificate of the web interface",
        type: "choice",
        none: "Made by the firewall itself",
        options: certificates,
        help: "Browsers warn about a certificate that the firewall made itself. Add your own on the page Certificates",
      },
    ],
  },
  {
    key: "dns",
    title: "DNS",
    fields: [
      { key: "forwarders", label: "Forward to", type: "list", options: fixedObjects, placeholder: "9.9.9.9", help: "Servers that answer names this firewall does not know" },
      {
        key: "encryptedForwarders",
        label: "Forward encrypted to",
        type: "items",
        help: "DNS over TLS. The provider cannot see or change the questions. The servers above are then only used to find the time servers",
        fields: [
          { key: "name", label: "Name", placeholder: "dns.quad9.net" },
          { key: "addresses", label: "Addresses", type: "list", options: fixedObjects, placeholder: "9.9.9.9" },
        ],
      },
      {
        key: "domains",
        label: "Other servers for some domains",
        type: "items",
        help: "Such as the domain of an office behind a VPN",
        fields: [
          { key: "name", label: "Domain", placeholder: "corp.example" },
          { key: "servers", label: "Servers", type: "list", options: fixedObjects, placeholder: "10.0.0.53" },
        ],
      },
      { key: "domain", label: "Local domain", placeholder: "home.arpa" },
      {
        key: "hosts",
        label: "Own names",
        type: "items",
        help: "The firewall answers these itself",
        fields: [
          { key: "name", label: "Name" },
          { key: "address", label: "Address", options: fixedObjects },
        ],
      },
    ],
  },
  { key: "ntp", title: "Time", fields: [{ key: "servers", label: "Time servers", type: "list", placeholder: "pool.ntp.org", help: "Zones with ntp access can use this firewall as their time server" }] },
];

/** Edits some settings of one part of the configuration. An empty part that is optional is removed. */
export function Section({ part, config, look = "main" }: { part: Part; config: Config; look?: "main" | "plain" }) {
  const { data } = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const [item, setItem] = useState<Item | null>(null);
  const now = item ?? flatten((config[part.key] ?? {}) as Item, part.fields);
  const shown = part.fields.filter((f) => f.show?.(now) ?? true);
  return (
    <Panel title={part.title}>
      <form
        className="@container space-y-5 p-5"
        onSubmit={async (e) => {
          e.preventDefault();
          const kept = Object.fromEntries(Object.entries(now).filter(([k, v]) => (v !== "" && v !== undefined) || k === "hostname"));
          for (const f of shown) if (f.type === "paragraphs" && kept[f.key]) kept[f.key] = (kept[f.key] as string[]).map((t) => t.trim()).filter(Boolean);
          const unused = (part.key === "mdns" || part.key === "igmpProxy") && Object.values(kept).every((v) => Array.isArray(v) && v.length === 0) || (part.key === "ups" && !kept.connection) || (part.key === "nat64" && !kept.enabled && !kept.zone);
          // Other settings of this part may have changed in the meantime.
          const own = (c: Config) => Object.fromEntries(Object.entries(c[part.key] ?? {}).filter(([k]) => !part.fields.some((f) => f.key.split(".")[0] === k)));
          const mine = unflatten(Object.fromEntries(Object.entries(kept).filter(([k]) => shown.some((f) => f.key === k || f.key.startsWith(`${k}.`)))), part.fields);
          await edit.mutateAsync((c) => Object.assign(c, { [part.key]: unused ? undefined : { ...own(c), ...mine } })).then(() => setItem(null), () => {});
        }}
      >
        {part.about && <p className="text-sm text-soft">{part.about}</p>}
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        <div className="grid gap-x-5 gap-y-5 @2xl:grid-cols-2 @5xl:grid-cols-3">
          {shown.map((f) => (
            <div key={f.key} className={f.type === "items" || f.type === "paragraphs" ? "col-span-full" : "min-w-0"}>
              <Input
                field={f}
                item={now}
                config={config}
                onChange={(v) => setItem({ ...now, [f.key]: v })}
                problems={data?.problems.filter((p) => samePath(p.path, [part.key, ...f.key.split(".")])).map((p) => p.message)}
              />
            </div>
          ))}
        </div>
        <div className="flex justify-end gap-2">
          {item && <Button onClick={() => setItem(null)}>Undo</Button>}
          <Button look={look} type="submit" disabled={!item || !operate || edit.isPending}>
            Save to draft
          </Button>
        </div>
      </form>
    </Panel>
  );
}

function Power() {
  const { manage } = useRights();
  const [asking, setAsking] = useState<"restart" | "shut-down" | null>(null);
  const power = useAction((action: "restart" | "shut-down") => take(client.POST("/system/power", { body: { action } })));
  if (!manage) return null;
  return (
    <Panel title="Restart or shut down">
      <div className="space-y-5 p-5">
        {power.error && <Notice tone="bad">{power.error.message}</Notice>}
        {power.isSuccess && (
          <Notice tone="warn">{power.variables === "restart" ? "The firewall restarts. This page works again in a few minutes." : "The firewall shuts down. Turn it on again at the machine."}</Notice>
        )}
        <p className="text-sm text-soft">Shut the firewall down before you unplug it. Changes that are not committed stay in the draft.</p>
        <div className="flex justify-end gap-2">
          <Button onClick={() => setAsking("shut-down")}>Shut down</Button>
          <Button onClick={() => setAsking("restart")}>Restart</Button>
        </div>
      </div>
      {asking && (
        <Dialog title={asking === "restart" ? "Restart the firewall?" : "Shut the firewall down?"} onClose={() => setAsking(null)}>
          <div className="space-y-5">
            <p>{asking === "restart" ? "All traffic stops until it is back, which takes a few minutes." : "All traffic stops. Somebody has to turn it on again at the machine."}</p>
            <div className="flex justify-end gap-2">
              <Button onClick={() => setAsking(null)}>Cancel</Button>
              <Button
                look="danger"
                onClick={() => {
                  power.mutate(asking);
                  setAsking(null);
                }}
              >
                {asking === "restart" ? "Restart" : "Shut down"}
              </Button>
            </div>
          </div>
        </Dialog>
      )}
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
        {scope.kind !== "shared" && <Power />}
      </div>
    </>
  );
}
