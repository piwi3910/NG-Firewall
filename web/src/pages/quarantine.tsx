import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { type ReactNode, useContext, useState } from "react";
import { client, type Config, take, useAction, useDraft, useEdit, useRights } from "../api";
import { CollectionPage, type Column, Words } from "../collection";
import { Feature, turn } from "../feature";
import { choices, ended, type Field, Input, type Item } from "../form";
import { Making, making } from "../making";
import { outsideZones, people } from "../objects";
import type { components } from "../schema";
import { live as onFirewall, scope } from "../scope";
import { Button, Cell, Check, Dialog, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { addressObjects, descriptionField, disabledField, nameColumn, nameField, names } from "./collections";
import { Section } from "./system";
import { texts } from "../texts/quarantine";

type Schemas = components["schemas"];
type Trigger = Schemas["QuarantineTrigger"];
type Action = Schemas["QuarantineAction"];
type Device = Schemas["QuarantinedDevice"];

const triggers: Record<Trigger, string> = {
  attack: "Attack", threat: "Threat", malware: "Malware", decoy: "Decoy", dns: "DNS", scan: "Scan", flood: "Flood", country: "Country", volume: "Volume", "sign-in": "Sign-in", "new-device": "New device",
};
const about: Record<Trigger, string> = {
  attack: "outbound IPS event", threat: "connection to a threat feed address", malware: "transfer of an infected file", decoy: "connection to a honeypot", dns: "DNS tunneling or DGA", scan: "host sweep or port scan",
  flood: "DoS protection limit exceeded", country: "connection to a new country", volume: "anomalous upload volume", "sign-in": "failed sign-ins to the firewall", "new-device": "first seen on the network",
};
const actions: Record<Action, string> = { alert: "Alert", restrict: "Restrict to internet", isolate: "Isolate", disconnect: "Disconnect" };
const tones = { alert: "plain", restrict: "warn", isolate: "bad", disconnect: "bad" } as const;
const actionsFrom = (...l: Action[]) => () => l.map((value) => ({ value, label: actions[value] }));
const ActionTag = ({ action }: { action: Action }) => <Tag tone={tones[action]}>{actions[action]}</Tag>;

/** What signatures of intrusion prevention are classified as. */
const categories = [
  "A Network Trojan was detected", "Malware Command and Control Activity Detected", "Domain Observed Used for C2 Detected", "Targeted Malicious Activity was Detected", "Exploit Kit Activity Detected", "Successful Credential Theft Detected",
  "Crypto Currency Mining Activity Detected", "Attempted Administrator Privilege Gain", "Successful Administrator Privilege Gain", "Attempted User Privilege Gain", "Web Application Attack", "Detection of a Network Scan", "Attempted Information Leak", "Attempted Denial of Service",
];

const settings: Field[] = [
  { key: "zones", label: "Monitored zones", type: "list", only: true, options: names("zones"), help: texts.zones },
  { key: "minutes", label: "Default duration (minutes)", help: texts.minutes, type: "number", placeholder: "60" },
  { key: "allow", label: "Allowed destinations", type: "list", only: true, options: addressObjects, help: texts.allow },
  { key: "noticeText", label: "Text on the block page", show: (i) => !!i.notice, help: texts.noticeText },
  { key: "notice", label: "Show a block page to isolated devices", type: "check", help: texts.notice },
  { key: "atSwitch", label: "Enforce isolation on switches and access points", type: "check", help: texts.atSwitch },
  {
    key: "protectInfrastructure", label: "Infrastructure", type: "own", help: texts.protectInfrastructure,
    edit: (v, onChange) => <Check checked={v !== false} onChange={(e) => onChange(e.target.checked ? undefined : false)}>Alert only for infrastructure</Check>,
  },
];

const attacks = (i: Item) => ((i.triggers as string[] | undefined) ?? []).includes("attack");
const acts = (i: Item) => i.action !== "alert";

const ruleFields: Field[] = [
  nameField,
  descriptionField,
  { key: "triggers", label: "Triggers", at: "Detection", type: "list", only: true, options: () => Object.entries(about).map(([value, text]) => ({ value, label: `${value}: ${text}` })), help: texts.triggers },
  { key: "severity", label: "Minimum IPS severity", at: "Detection", type: "choice", none: "major", options: choices("critical", "minor"), show: attacks, help: texts.severity },
  { key: "count", label: "Threshold (detections)", at: "Detection", type: "number", placeholder: "1", help: texts.count },
  { key: "withinMinutes", label: "Time window (minutes)", at: "Detection", type: "number", placeholder: "60", show: (i) => Number(i.count) > 1, help: texts.withinMinutes },
  { key: "zones", label: "Zones", at: "Scope", type: "list", only: true, options: names("zones"), any: "All monitored zones", help: texts.ruleZones },
  { key: "devices", label: "Devices", at: "Scope", type: "list", only: true, options: addressObjects, any: "All devices", help: texts.devices },
  { key: "users", label: "Users and groups", at: "Scope", type: "list", only: true, options: people, any: "Any user", help: texts.users },
  { key: "action", label: "Action", at: "Response", type: "choice", options: actionsFrom("alert", "restrict", "isolate", "disconnect"), help: texts.action },
  { key: "minutes", label: "Duration (minutes)", at: "Response", type: "number", placeholder: "As in the settings", show: acts, help: texts.ruleMinutes },
  { key: "approval", label: "Require approval", at: "Response", type: "check", show: acts, help: texts.approval },
  { key: "escalate", label: "Double the duration for repeat offenders", at: "Response", type: "check", show: acts, help: texts.escalate },
  { key: "categories", label: "IPS categories", type: "list", only: true, options: () => categories.map((value) => ({ value })), any: "All categories", show: attacks, more: true, help: texts.categories },
  disabledField,
];

const rulesOf = making((c) => (c.quarantine?.rules ?? []).map((r) => ({ value: r.name })), "quarantine.rules");

const overrideFields: Field[] = [
  nameField,
  { key: "devices", label: "Devices", type: "list", options: addressObjects, placeholder: "Object, IP or MAC address", help: texts.overrideDevices },
  { key: "rules", label: "Rules", type: "list", only: true, options: rulesOf, any: "All rules", help: texts.overrideRules },
  { key: "action", label: "Action", type: "choice", options: () => [{ value: "exempt", label: "Exempt" }, { value: "alert", label: "Alert only" }], help: texts.overrideAction },
  { key: "reason", label: "Reason", help: texts.reason },
  { key: "until", label: "Expires", type: "time", help: texts.until },
  disabledField,
];

const useStatus = () => useQuery({ queryKey: ["quarantine"], queryFn: () => take(client.GET("/status/quarantine")), refetchInterval: 5000, enabled: onFirewall });

/** The zones with networks inside, which are those that go out through NAT. */
function inside(c: Config) {
  const out = outsideZones(c);
  return c.zones.filter((z) => !out.has(z.name) && z.interfaces.length > 0).map((z) => z.name);
}

const addFields: Field[] = [
  { key: "address", label: "Device address", net: {}, placeholder: "192.168.1.20", help: texts.address },
  { key: "action", label: "Action", type: "choice", options: actionsFrom("restrict", "isolate", "disconnect"), help: texts.manualAction },
  { key: "minutes", label: "Duration (minutes)", type: "number", placeholder: "As in the settings", help: texts.minutes2 },
  { key: "text", label: "Reason", help: texts.text },
];
const changeFields: Field[] = [
  { key: "action", label: "Action", type: "choice", options: actionsFrom("restrict", "isolate", "disconnect"), help: texts.manualAction },
  { key: "minutes", label: "Duration (minutes)", type: "number", placeholder: "Unchanged", help: texts.changeMinutes },
];

/** A small form for what takes effect without a commit. */
function Ask({ title, fields, start, config, ready, label, run, onClose }: { title: string; fields: Field[]; start: Item; config: Config; ready: (i: Item) => boolean; label: string; run: (i: Item) => Promise<unknown>; onClose: () => void }) {
  const [item, setItem] = useState<Item>(start);
  const act = useAction(run);
  return (
    <Dialog title={title} onClose={onClose}>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          act.mutate(item, { onSuccess: onClose });
        }}
      >
        {act.error && <Notice tone="bad">{act.error.message}</Notice>}
        {fields.map((f) => (
          <Input key={f.key} field={f} item={item} config={config} onChange={(v) => setItem({ ...item, [f.key]: v })} />
        ))}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" look="main" disabled={!ready(item) || act.isPending}>
            {label}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function Who({ name, id, addresses }: { name?: string; id: string; addresses: string[] }) {
  const below = [...new Set([...addresses, id])];
  return (
    <Cell sort={name ?? addresses[0] ?? id}>
      {name && <p>{name}</p>}
      <p className={`max-w-xs font-mono break-words ${name ? "text-xs text-soft" : ""}`}>{below.join(" ")}</p>
    </Cell>
  );
}

function Why({ text, rule, by }: { text: string; rule?: string; by?: string }) {
  const more = [rule && `rule ${rule}`, by && `by ${by}`].filter(Boolean).join(", ");
  return (
    <Cell>
      <p className="max-w-md">{text}</p>
      {more && <p className="text-xs text-soft">{more}</p>}
    </Cell>
  );
}

type Except = (x: { mac?: string; id: string; rule?: string }) => void;

function Devices({ config, onExcept }: { config: Config; onExcept: Except }) {
  const s = useStatus();
  const release = useAction((device: string) => take(client.DELETE("/status/quarantine/{device}", { params: { path: { device } } })));
  const approve = useAction((device: string) => take(client.POST("/status/quarantine/{device}/approve", { params: { path: { device } } })));
  const { operate } = useRights();
  const [adding, setAdding] = useState(false);
  const [changing, setChanging] = useState<Device | null>(null);
  const error = s.error ?? release.error ?? approve.error;
  const busy = release.isPending || approve.isPending;
  const row = (d: Device, buttons: ReactNode, end: string) => (
    <tr key={d.id}>
      <Who name={d.hostname} id={d.id} addresses={d.addresses} />
      <Cell className="whitespace-nowrap">
        <ActionTag action={d.action} />
      </Cell>
      <Why text={d.text} rule={d.rule} by={d.by} />
      <Cell sort={d.since} className="whitespace-nowrap">
        {when(d.since)}
        {!!d.earlier && <p className="text-xs text-soft">{d.earlier} earlier</p>}
      </Cell>
      <Cell sort={end} className="whitespace-nowrap">{when(end)}</Cell>
      <Cell className="w-0 py-1">{operate && <div className="flex justify-end gap-2">{buttons}</div>}</Cell>
    </tr>
  );
  const except = (d: Device) => (
    <Button aria-label={`Add an override for ${d.hostname ?? d.id}`} className="whitespace-nowrap" onClick={() => onExcept(d)}>
      Override
    </Button>
  );
  return (
    <>
      {error && <Notice tone="bad">{error.message}</Notice>}
      {!!s.data?.waiting.length && (
        <Panel title="Pending approval" about={texts.approval} className="mb-4">
          <Table head={["Device", "Action", "Reason", "Requested", "Expires", ""]} empty="">
            {s.data.waiting.map((d) =>
              row(d, (
                <>
                  <Button look="main" aria-label={`Approve ${d.hostname ?? d.id}`} disabled={busy} onClick={() => approve.mutate(d.id)}>Approve</Button>
                  <Button aria-label={`Decline ${d.hostname ?? d.id}`} disabled={busy} onClick={() => release.mutate(d.id)}>Decline</Button>
                  {except(d)}
                </>
              ), d.until),
            )}
          </Table>
        </Panel>
      )}
      {s.data?.enabled && (
        <Panel title="Quarantined devices" className="mb-4" actions={operate && <Button onClick={() => setAdding(true)}><Plus size={16} /> Quarantine device</Button>}>
          <Table sorts head={["Device", "Action", "Reason", "Since", "Expires", ""]} empty="No device is in quarantine.">
            {s.data.devices.map((d) =>
              row(d, (
                <>
                  <Button aria-label={`Release ${d.hostname ?? d.id}`} disabled={busy} onClick={() => release.mutate(d.id)}>Release</Button>
                  <Button aria-label={`Change ${d.hostname ?? d.id}`} onClick={() => setChanging(d)}>Change</Button>
                  {except(d)}
                </>
              ), d.until),
            )}
          </Table>
        </Panel>
      )}
      {adding && (
        <Ask title="Quarantine a device" label="Quarantine" fields={addFields} start={{ action: "isolate" }} config={config} ready={(i) => !!i.address} onClose={() => setAdding(false)}
          run={(i) => take(client.POST("/status/quarantine", { body: i as Schemas["QuarantineRequest"] }))} />
      )}
      {changing && (
        <Ask title={`Change the quarantine of ${changing.hostname ?? changing.id}`} label="Change" fields={changeFields} start={{ action: changing.action }} config={config} ready={(i) => !!i.minutes || i.action !== changing.action} onClose={() => setChanging(null)}
          run={(i) => take(client.PATCH("/status/quarantine/{device}", { params: { path: { device: changing.id } }, body: i as Schemas["QuarantineChange"] }))} />
      )}
    </>
  );
}

const scopeOf = (i: Item) => [...((i.zones as string[]) ?? []), ...((i.devices as string[]) ?? []), ...((i.users as string[]) ?? [])];

const ruleColumns = (of: (i: Item) => Schemas["QuarantineRuleStatus"] | undefined): Column[] => [
  nameColumn,
  {
    head: "Triggers",
    cell: (i) => {
      const off = of(i)?.unavailable ?? [];
      const needs = Number(i.count ?? 1) > 1 ? `${i.count} in ${i.withinMinutes ?? 60} min` : "";
      return (
        <div className="max-w-sm">
          <p className="flex flex-wrap gap-1">{((i.triggers as Trigger[]) ?? []).map((t) => <Tag key={t}>{triggers[t]}</Tag>)}</p>
          {(attacks(i) || needs) && <p className="mt-1 text-xs text-soft">{[attacks(i) && `severity ${String(i.severity ?? "major")}${i.severity === "critical" ? "" : " or higher"}`, needs].filter(Boolean).join(", ")}</p>}
          {off.length > 0 && !i.disabled && <p className="mt-1 text-xs text-warn">{`Unavailable: ${off.map((t) => triggers[t]).join(", ")}`}</p>}
        </div>
      );
    },
  },
  { head: "Scope", cell: (i) => <Words of={scopeOf(i)} any="All monitored zones" /> },
  {
    head: "Action",
    cell: (i) => {
      const more = acts(i) ? [i.approval && "after approval", i.minutes && `${i.minutes} min`, i.escalate && "doubles on repeat"].filter(Boolean).join(", ") : "";
      return (
        <>
          <ActionTag action={i.action as Action} />
          {more && <p className="mt-1 text-xs text-soft">{more}</p>}
        </>
      );
    },
  },
  {
    head: "Matches, 7 days", live: true,
    cell: (i) => {
      const s = of(i);
      if (!s?.matches) return s ? "0" : "—";
      return (
        <>
          {s.matches}
          <p className="text-xs text-soft">{`${s.devices} device${s.devices === 1 ? "" : "s"}, last ${s.last ? when(s.last) : "—"}`}</p>
        </>
      );
    },
  },
];

const usePreview = (revision?: number) => useQuery({ queryKey: ["quarantine-preview", revision], queryFn: () => take(client.GET("/status/quarantine-preview")), refetchInterval: 30_000, enabled: onFirewall && revision !== undefined, placeholderData: keepPreviousData });

function Rules() {
  // Of the draft, so that a new rule also tells what it lacks.
  const live = usePreview(useDraft().data?.revision);
  return (
    <CollectionPage
      part
      ordered
      name="quarantine.rules"
      noun="quarantine rule"
      title="Rules"
      about={texts.rules}
      empty="No rules, so only an administrator puts a device in quarantine."
      fresh={() => ({ name: "", triggers: [], action: "isolate" })}
      columns={ruleColumns((i) => live.data?.rules.find((r) => r.name === i.name))}
      fields={ruleFields}
    />
  );
}

/** Adds those of the starter rules that are missing. */
function Starter({ config }: { config: Config }) {
  const { data } = useStatus();
  const edit = useEdit();
  const { operate } = useRights();
  const missing = (data?.starter ?? []).filter((r) => !config.quarantine?.rules?.some((x) => x.name === r.name));
  if (!operate || !config.quarantine?.enabled || !missing.length) return null;
  return (
    <div className="mt-3 flex flex-wrap items-center gap-3 text-sm text-soft">
      <Button disabled={edit.isPending} onClick={() => edit.mutate((c) => void (c.quarantine = { ...c.quarantine, rules: [...(c.quarantine?.rules ?? []), ...missing] }))}>
        <Plus size={16} /> Add starter rules
      </Button>
      <span>{missing.map((r) => r.name).join(", ")}</span>
      {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
    </div>
  );
}

function Overrides({ prefill, onPrefilled }: { prefill?: Item; onPrefilled?: () => void }) {
  return (
    <CollectionPage
      part
      name="quarantine.overrides"
      noun="override"
      title="Overrides"
      about={texts.overrides}
      empty="No overrides."
      fresh={() => ({ name: "", devices: [], action: "exempt" })}
      prefill={prefill}
      onPrefilled={onPrefilled}
      columns={[
        nameColumn,
        { head: "Devices", cell: (i) => <Words of={i.devices} /> },
        { head: "Rules", cell: (i) => <Words of={i.rules} any="All rules" /> },
        { head: "Action", cell: (i) => (i.action === "alert" ? "Alert only" : "Exempt") },
        { head: "Reason", cell: (i) => <p className="max-w-xs break-words">{String(i.reason ?? "—")}</p> },
        { head: "Expires", cell: (i) => (i.until ? ended(i.until) ? <Tag tone="warn">Expired</Tag> : when(String(i.until)) : "Never") },
        { head: "Added by", cell: (i) => (<>{String(i.by ?? "—")}{!!i.added && <p className="text-xs text-soft">{when(String(i.added))}</p>}</>) },
      ]}
      fields={overrideFields}
    />
  );
}

function Preview({ revision, onExcept }: { revision: number; onExcept: Except }) {
  const p = usePreview(revision);
  const { operate } = useRights();
  const short = p.data && Date.now() - new Date(p.data.since).getTime() < 6.5 * 864e5;
  return (
    <Panel title="Preview, last 7 days" about={texts.preview} className="mt-4" state={p.data && <span className="text-xs text-soft">{`${p.data.detections} detections${short ? `, recorded since ${when(p.data.since)}` : ""}`}</span>}>
      {p.error && <Notice tone="bad">{p.error.message}</Notice>}
      <Table sorts head={["Device", "Rule", "Action", "Times", "Last detection", ""]} empty={p.data ? "The rules would not have matched any device." : "Loading…"}>
        {(p.data?.devices ?? []).map((d) => (
          <tr key={`${d.device} ${d.rule}`}>
            <Who name={d.hostname} id={d.device} addresses={[d.address]} />
            <Cell>{d.rule}</Cell>
            <Cell>
              <ActionTag action={d.action} />
              {(d.approval || d.limitedBy) && <p className="mt-1 text-xs text-soft">{d.limitedBy ? `limited by ${d.limitedBy}` : "after approval"}</p>}
            </Cell>
            <Cell>{d.times}</Cell>
            <Why text={d.text} />
            <Cell className="w-0 py-1">{operate && !d.limitedBy && <Button aria-label={`Add an override for ${d.hostname ?? d.device}`} onClick={() => onExcept({ id: d.device, rule: d.rule })}>Override</Button>}</Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

const outcomes: Record<Schemas["QuarantinePeriod"]["outcome"], [string, "plain" | "good" | "warn" | "bad"]> = {
  active: ["Active", "bad"], waiting: ["Pending approval", "warn"], expired: ["Expired", "plain"], released: ["Released", "good"], declined: ["Declined", "good"], unanswered: ["Not answered", "plain"],
};

function History() {
  const h = useQuery({ queryKey: ["quarantine-history"], queryFn: () => take(client.GET("/status/quarantine-history")), refetchInterval: 15_000 });
  return (
    <Panel title="History, last 90 days" about={texts.history} className="mt-4">
      {h.error && <Notice tone="bad">{h.error.message}</Notice>}
      <Table sorts head={["Device", "Action", "Reason", "Since", "Until", "Outcome"]} empty={h.data ? "No device was in quarantine." : "Loading…"}>
        {(h.data ?? []).map((d) => (
          <tr key={`${d.device} ${d.since}`}>
            <Who name={d.hostname} id={d.device} addresses={d.addresses} />
            <Cell className="whitespace-nowrap"><ActionTag action={d.action} /></Cell>
            <Why text={d.text} rule={d.rule} by={d.by} />
            <Cell sort={d.since} className="whitespace-nowrap">{when(d.since)}</Cell>
            <Cell sort={d.until} className="whitespace-nowrap">{when(d.until)}</Cell>
            <Cell>
              <Tag tone={outcomes[d.outcome][1]}>{outcomes[d.outcome][0]}</Tag>
              {d.endedBy && <p className="mt-1 text-xs text-soft">by {d.endedBy}</p>}
            </Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

function Infrastructure() {
  const { data } = useStatus();
  if (!data?.protected.length) return null;
  return (
    <Panel title="Protected infrastructure" about={texts.infrastructure} className="mt-4">
      <Table sorts head={["Name", "Address", "Role"]} empty="">
        {data.protected.map((p) => (
          <tr key={`${p.role} ${p.address}`}>
            <Cell>{p.name}</Cell>
            <Cell className="font-mono">{p.address}</Cell>
            <Cell>{p.role}</Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

/** Warns about zones that quarantine makes no sense for. */
function Zones({ config }: { config: Config }) {
  const edit = useEdit();
  const { operate } = useRights();
  const q = config.quarantine;
  if (!q?.enabled) return null;
  const out = outsideZones(config);
  const wrong = (q.zones ?? []).filter((z) => out.has(z));
  const own = inside(config);
  if (!wrong.length && q.zones?.length) return null;
  return (
    <Notice tone="warn">
      <span className="flex flex-wrap items-center justify-between gap-3">
        {wrong.length ? `${wrong.join(", ")} is an external zone. Quarantine is for internal devices. To block senders on the internet, use the blocklist.` : "No zone is monitored, so no device can go into quarantine."}
        {operate && own.length > 0 && <Button disabled={edit.isPending} onClick={() => edit.mutate((c) => void (c.quarantine = { ...c.quarantine, zones: inside(c) }))}>{`Monitor ${own.join(", ")}`}</Button>}
      </span>
    </Notice>
  );
}

export function Quarantine() {
  const draft = useDraft();
  const asked = useContext(Making);
  const [prefill, setPrefill] = useState<Item | undefined>();
  if (asked) return <><Rules /><Overrides /></>;
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config, revision } = draft.data;
  const q = config.quarantine;
  const except: Except = (x) => setPrefill({ devices: [x.mac ?? x.id], ...(x.rule && { rules: [x.rule] }) });
  return (
    <>
      <PageHead title="Quarantine" about={texts.quarantine} />
      <Feature
        title="Automatic quarantine"
        part="quarantine"
        value={!q?.enabled ? "off" : q.monitor ? "monitor" : "on"}
        modes={[
          { value: "off", label: "Off", about: texts.off },
          { value: "monitor", label: "Monitor only", about: texts.monitor },
          { value: "on", label: "On", about: texts.on },
        ]}
        onChange={(c, v) => {
          // The firewall adds the starter rules and the internal zones.
          turn(c, "quarantine", v !== "off");
          if (v !== "off" && c.quarantine) c.quarantine.monitor = v === "monitor" || undefined;
        }}
      >
        <Zones config={config} />
      </Feature>
      {scope.kind !== "shared" && <Devices config={config} onExcept={except} />}
      <Rules />
      {scope.kind !== "shared" && <Starter config={config} />}
      <Overrides prefill={prefill} onPrefilled={() => setPrefill(undefined)} />
      {scope.kind !== "shared" && <Preview revision={revision} onExcept={except} />}
      <div className="mt-4">
        <Section part={{ key: "quarantine", title: "Settings", fields: settings }} config={config} look="plain" />
      </div>
      {scope.kind !== "shared" && <><Infrastructure /><History /></>}
    </>
  );
}
