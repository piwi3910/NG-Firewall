import { useQuery } from "@tanstack/react-query";
import { useContext } from "react";
import { client, type Config, take, useDraft } from "../api";
import { CollectionPage } from "../collection";
import type { Field, Item } from "../form";
import { Making, making } from "../making";
import { fixedObjects, monitors } from "../objects";
import { timeRanges } from "../policy";
import { live as onFirewall } from "../scope";
import { Notice, PageHead, Panel, Tag, when } from "../ui";
import { descriptionField, disabledField, nameColumn, nameField, names } from "./collections";
import { type Part, Section } from "./system";
import { texts } from "../texts/watchdog";

const on = (...t: string[]) => (i: Item) => t.includes(String(i.check));
const does = (...t: string[]) => (i: Item) => t.includes(String(i.action));

const checks = [
  { value: "ping", label: "ICMP echo (ping)" },
  { value: "tcp", label: "TCP connect" },
  { value: "http", label: "HTTP request" },
  { value: "dns", label: "DNS query" },
  { value: "monitor", label: "Monitor state" },
  { value: "container", label: "Container health" },
  { value: "module", label: "Module health" },
];
const moduleOptions = () => [
  { value: "platform", label: "Kubernetes API" },
  { value: "ips", label: "Intrusion prevention" },
  { value: "antivirus", label: "Malware scanning" },
  { value: "dns-filter", label: "DNS filtering" },
  { value: "ai-gateway", label: "AI gateway" },
  { value: "backup", label: "VM and pod backup" },
];
const repairs = [
  { value: "restart-interface", label: "Restart an interface" },
  { value: "restart-container", label: "Restart a container" },
  { value: "restart-module", label: "Restart a module" },
  { value: "restart-firewall", label: "Reboot the firewall" },
  { value: "run-actions", label: "Run actions" },
];
const label = (l: { value: string; label: string }[], v: unknown) => l.find((o) => o.value === v)?.label ?? String(v ?? "");
const containers = (c: Config) => (c.containers ?? []).map((x) => ({ value: x.name }));
const actions = making((c) => (c.actions ?? []).map((a) => ({ value: a.name })), "actions");

function looksAt(i: Item): string {
  if (i.check === "module") return label(moduleOptions(), i.module);
  const at = String(i.target ?? i.monitor ?? i.container ?? "");
  return i.port ? `${at} port ${i.port}${i.path ? `, page ${i.path}` : ""}` : at;
}

function repairOf(i: Item): string {
  switch (i.action) {
    case "restart-interface": return `Restart interface ${i.restartInterface ?? ""}`;
    case "restart-container": return `Restart container ${i.restartContainer || (i.container ?? "")}`;
    case "restart-module": return `Restart ${label(moduleOptions(), i.restartModule || i.module)}`;
    case "restart-firewall": return "Reboot the firewall";
    default: return `Run ${((i.run as string[] | undefined) ?? []).join(", ")}`;
  }
}

const fields: Field[] = [
  nameField,
  descriptionField,
  { key: "check", label: "Health check", help: texts.check, at: "If this fails", type: "choice", options: () => checks },
  { key: "target", label: "Target", at: "If this fails", options: fixedObjects, show: on("ping", "tcp", "http", "dns"), help: texts.target },
  { key: "monitor", label: "Monitor", help: texts.monitor, at: "If this fails", type: "choice", options: monitors, show: on("monitor") },
  { key: "container", label: "Container", help: texts.container, at: "If this fails", type: "choice", options: containers, show: on("container") },
  { key: "module", label: "Module", help: texts.module, at: "If this fails", type: "choice", options: moduleOptions, show: on("module") },
  { key: "port", label: "Port", at: "If this fails", type: "number", show: on("tcp", "container"), help: texts.port },
  { key: "path", label: "Path", at: "If this fails", placeholder: "/", show: (i) => i.check === "container" && !!i.port, help: texts.path },
  { key: "failures", label: "Failure threshold", help: texts.failures, at: "If this fails", type: "number", placeholder: "3" },
  { key: "intervalSeconds", label: "Interval (seconds)", help: texts.intervalSeconds, at: "If this fails", type: "number", placeholder: "10" },
  { key: "action", label: "Recovery action", help: texts.action, at: "Then do this", type: "choice", options: () => repairs },
  { key: "restartInterface", label: "Interface", at: "Then do this", type: "choice", options: names("interfaces"), show: does("restart-interface"), help: texts.restartInterface },
  { key: "restartContainer", label: "Container", help: texts.restartContainer, at: "Then do this", type: "choice", none: "The monitored one", options: containers, show: does("restart-container") },
  { key: "restartModule", label: "Module", help: texts.restartModule, at: "Then do this", type: "choice", none: "The monitored one", options: moduleOptions, show: does("restart-module") },
  { key: "run", label: "Actions", help: texts.run, at: "Then do this", type: "list", only: true, options: actions, show: does("run-actions") },
  { key: "afterwards", label: "Actions on recovery", at: "Then do this", type: "list", only: true, options: actions, help: texts.afterwards },
  { key: "attempts", label: "Maximum attempts", help: texts.attempts, at: "If that does not help", type: "number", placeholder: "3", show: (i) => i.action !== "restart-firewall" },
  { key: "waitSeconds", label: "Grace period (seconds)", at: "If that does not help", type: "number", placeholder: "60", show: (i) => i.action !== "restart-firewall", help: texts.waitSeconds },
  { key: "atLast", label: "Escalation", help: texts.atLast, at: "If that does not help", type: "choice", none: "Stop and alert", options: () => [{ value: "restart-firewall", label: "Reboot the firewall" }], show: (i) => i.action !== "restart-firewall" },
  { key: "during", label: "Recovery schedule", at: "Then do this", type: "list", only: true, options: timeRanges, any: "Always", help: texts.during },
  { key: "interface", label: "Source interface", help: texts.interface, type: "choice", none: "Routing table", options: names("interfaces"), show: on("ping", "tcp", "http"), more: true },
  disabledField,
];

const useWatchdog = () => useQuery({ queryKey: ["watchdog"], queryFn: () => take(client.GET("/status/watchdog")), refetchInterval: 5000, enabled: onFirewall });

const states = {
  elsewhere: ["plain", "on the other member"], waiting: ["plain", "waiting"], good: ["good", "works"], failing: ["warn", "failing"], repairing: ["bad", "repairing"], "gave-up": ["bad", "gave up"],
} as const;

function Rules() {
  const live = useWatchdog();
  const of = (i: Item) => live.data?.rules.find((r) => r.name === i.name);
  return (
    <CollectionPage
      part
      name="watchdog.rules"
      noun="rule"
      title="Rules"
      about={texts.rules}
      empty="No rules yet. An example: when 9.9.9.9 does not answer, take the internet interface down and up."
      fresh={() => ({ name: "", check: "ping", action: "restart-interface" })}
      columns={[
        nameColumn,
        {
          head: "State", live: true,
          cell: (i) => {
            const s = of(i);
            if (!s || i.disabled) return <Tag>{i.disabled ? "off" : "not running"}</Tag>;
            const [tone, word] = states[s.state];
            return (
              <>
                <Tag tone={tone}>{word}</Tag>
                {s.error && s.state !== "good" && <p className="mt-1 max-w-xs text-xs break-words text-soft">{s.error}</p>}
                {s.next && <p className="mt-1 text-xs text-soft">next recovery {when(s.next)}</p>}
              </>
            );
          },
        },
        { head: "Health check", cell: (i) => (<>{label(checks, i.check)}<p className="text-xs text-soft">{looksAt(i)}</p></>) },
        { head: "Recovery action", cell: (i) => (<>{repairOf(i)}{!!(i.during as string[] | undefined)?.length && <p className="text-xs text-soft">only in {(i.during as string[]).join(", ")}</p>}{i.atLast === "restart-firewall" && <p className="text-xs text-soft">then reboot the firewall</p>}</>) },
        {
          head: "Last recovery", live: true,
          cell: (i) => {
            const s = of(i);
            if (!s?.lastActionAt) return "—";
            return (
              <>
                {when(s.lastActionAt)}
                <p className={`max-w-xs text-xs break-words ${s.lastActionError ? "text-bad" : "text-soft"}`}>{s.lastActionError ?? `${s.attempts} attempt${s.attempts === 1 ? "" : "s"}, ${s.lastAction}`}</p>
              </>
            );
          },
        },
      ]}
      fields={fields}
    />
  );
}

const hang: Part = {
  key: "watchdog",
  title: "System watchdog",
  fields: [
    { key: "restartOnHang", label: "Hardware watchdog timer", type: "check", help: texts.restartOnHang },
    { key: "hangSeconds", label: "Timeout (seconds)", help: texts.hangSeconds, type: "number", placeholder: "60", show: (i) => !!i.restartOnHang },
    { key: "restartsPerDay", label: "Maximum reboots per 24 hours", type: "number", placeholder: "2", help: texts.restartsPerDay },
  ],
};

function State() {
  const { data, error } = useWatchdog();
  const h = data?.hang;
  if (!h) return <p className="p-4 text-sm text-soft">{error?.message ?? "Loading…"}</p>;
  const [tone, word] = ({ off: ["plain", "off"], starting: ["warn", "starting"], active: ["good", "watching"], paused: ["warn", "paused"], fault: ["bad", "failed"] } as const)[h.state];
  const rows: [string, string][] = [
    ["Watchdog", h.device ? `${h.device}, ${h.hardware ? "hardware" : "software"}` : "—"],
    ["Last unexpected reboot", h.lastRestart ? `${when(h.lastRestart)}. ${h.lastReason ?? ""}` : "—"],
    ["Reboots by rules, last 24 hours", String(data.restarts)],
  ];
  return (
    <div className="space-y-4 p-4">
      <Tag tone={tone}>{word}</Tag>
      {h.message && <Notice tone={h.state === "fault" ? "bad" : "warn"}>{h.message}</Notice>}
      {h.device && !h.hardware && <p className="text-sm text-soft">This machine has no watchdog of its own that Linux knows. The one in software helps when services or the disk hang, but not when Linux itself stops.</p>}
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm">
        {rows.map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-soft">{k}</dt>
            <dd>{v}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export function Watchdog() {
  const { data, error } = useDraft();
  const asked = useContext(Making);
  if (asked) return <Rules />;
  if (!data) return <p className="text-soft">{error?.message ?? "Loading…"}</p>;
  return (
    <>
      <PageHead title="Watchdog" about={texts.watchdog} />
      <div className="space-y-4">
        <Section part={hang} config={data.config} look="plain" />
        {onFirewall && (
          <Panel title="State">
            <State />
          </Panel>
        )}
      </div>
      <Rules />
    </>
  );
}
