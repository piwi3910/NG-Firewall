import { useId, useState } from "react";
import { type Config, client, samePath, take, useAction, useDraft, useEdit, useRights } from "../api";
import { type Field, flatten, Input, type Item, PartOf, unflatten, same } from "../form";
import type { About } from "../help";
import { Lines, wholeLine } from "../lines";
import { Button, Dialog, Notice, PageHead, Panel } from "../ui";
import { certificates } from "../objects";
import { texts } from "../texts/system";
import { usualPort } from "../webport";

export type Part = { key: "api" | "signIn" | "system" | "dns" | "ntp" | "acme" | "mdns" | "igmpProxy" | "ips" | "antivirus" | "assistant" | "decryption" | "dnsFilter" | "webFirewall" | "threatBlocking" | "quarantine" | "decoy" | "behaviour" | "incidents" | "blockAttackers" | "updates" | "ups" | "nat64" | "bastion" | "portal" | "radius" | "guestAccess" | "reporting" | "aiGateway" | "proxy" | "watchdog" | "workloadBackup"; title: string; about?: About; fields: Field[] };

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
      { key: "hostname", label: "Hostname", help: texts.hostname },
      {
        key: "timezone",
        label: "Time zone",
        type: "choice",
        none: "UTC",
        options: () => zones,
        help: texts.timezone,
      },
      {
        key: "keyboard",
        label: "Keyboard layout",
        type: "choice",
        none: "Installer default",
        options: () => Object.entries(keyboards).map(([value, label]) => ({ value, label })),
        help: texts.keyboard,
      },
      {
        key: "certificate",
        label: "Web interface certificate",
        type: "choice",
        none: "Self-signed",
        options: certificates,
        help: texts.certificate,
      },
      {
        key: "webPort",
        label: "HTTPS port of the web interface and API",
        type: "number",
        placeholder: String(usualPort),
        help: texts.webPort,
      },
      {
        key: "powerProfile",
        label: "Power profile",
        type: "choice",
        none: "Default (balanced)",
        options: () => [
          { value: "balanced", label: "Balanced" },
          { value: "low-latency", label: "Low latency" },
        ],
        help: texts.powerProfile,
      },
    ],
  },
];

/** Edits some settings of one part of the configuration. An empty part that is optional is removed. */
export function Section({ part, config, look = "main" }: { part: Part; config: Config; look?: "main" | "plain" }) {
  const { data } = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const [item, setItem] = useState<Item | null>(null);
  const saved = flatten((config[part.key] ?? {}) as Item, part.fields);
  const now = item ?? saved;
  const shown = part.fields.filter((f) => f.show?.(now) ?? true);
  const form = useId();
  return (
    <Panel
      title={part.title}
      about={part.about}
      part={part.key}
      actions={
        <>
          {item && <Button onClick={() => setItem(null)}>Undo</Button>}
          <Button look={look} type="submit" form={form} disabled={!item || !operate || edit.isPending}>
            Save to draft
          </Button>
        </>
      }
    >
      <form
        id={form}
        className="@container space-y-3 px-4 py-3"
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
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        <PartOf value={part.key}>
        <Lines fields={shown}>
          {(f) => (
            <div key={f.key} data-field={f.key} className={wholeLine(f) ? "col-span-full" : "min-w-0"}>
              <Input
                field={f}
                item={now}
                config={config}
                onChange={(v) => setItem({ ...now, [f.key]: v, ...f.then?.(v, now, {}) })}
                // They are about the draft, so not about a value that is not saved yet.
                problems={data?.problems.filter((p) => same(now[f.key], saved[f.key]) && samePath(p.path, [part.key, ...f.key.split(".")])).map((p) => p.message)}
              />
            </div>
          )}
        </Lines>
        </PartOf>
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
    <Panel
      title="Power"
      about={texts.power}
      actions={
        <>
          <Button onClick={() => setAsking("shut-down")}>Shut down</Button>
          <Button onClick={() => setAsking("restart")}>Restart</Button>
        </>
      }
    >
      {(power.error || power.isSuccess) && <div className="p-4">
        {power.error && <Notice tone="bad">{power.error.message}</Notice>}
        {power.isSuccess && (
          <Notice tone="warn">{power.variables === "restart" ? "The firewall restarts. This page works again in a few minutes." : "The firewall shuts down. Turn it on again at the machine."}</Notice>
        )}
      </div>}
      {asking && (
        <Dialog title={asking === "restart" ? "Restart the firewall?" : "Shut the firewall down?"} onClose={() => setAsking(null)}>
          <div className="space-y-4">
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

/** Only administrators see the settings of the sign-in, which this one belongs to. */
const address: Part = {
  key: "signIn",
  title: "Web interface",
  fields: [{ key: "url", label: "External URL", placeholder: "https://fw.example.com", help: texts.url }],
};

export function System() {
  const { manage } = useRights();
  const { data, error } = useDraft();
  if (!data) return <p className="text-soft">{error?.message ?? "Loading…"}</p>;
  return (
    <>
      <PageHead title="System" />
      <div className="space-y-4">
        {sections.map((s) => (
          <Section key={s.key} part={s} config={data.config} />
        ))}
        {manage && <Section part={address} config={data.config} look="plain" />}
        <Power />
      </div>
    </>
  );
}
