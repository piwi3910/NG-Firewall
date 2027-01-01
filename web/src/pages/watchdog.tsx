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

const on = (...t: string[]) => (i: Item) => t.includes(String(i.check));
const does = (...t: string[]) => (i: Item) => t.includes(String(i.action));

const checks = [
  { value: "ping", label: "An address answers a ping" },
  { value: "tcp", label: "A port takes connections" },
  { value: "http", label: "A web address opens" },
  { value: "dns", label: "A name can be looked up" },
  { value: "monitor", label: "A monitor is up" },
  { value: "container", label: "A container runs and answers" },
  { value: "module", label: "A module of the firewall runs" },
];
const moduleOptions = () => [
  { value: "platform", label: "Kubernetes itself" },
  { value: "ips", label: "Intrusion prevention" },
  { value: "antivirus", label: "Malware scanning" },
  { value: "dns-filter", label: "DNS filtering" },
  { value: "ai-gateway", label: "AI gateway" },
  { value: "backup", label: "VM and pod backup" },
];
const repairs = [
  { value: "restart-interface", label: "Take an interface down and up" },
  { value: "restart-container", label: "Restart a container" },
  { value: "restart-module", label: "Restart a module" },
  { value: "restart-firewall", label: "Restart the whole firewall" },
  { value: "run-actions", label: "Run actions, such as turning on a backup" },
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
    case "restart-firewall": return "Restart the firewall";
    default: return `Run ${((i.run as string[] | undefined) ?? []).join(", ")}`;
  }
}

const fields: Field[] = [
  nameField,
  descriptionField,
  { key: "check", label: "What has to work", at: "If this fails", type: "choice", options: () => checks },
  { key: "target", label: "Target", at: "If this fails", options: fixedObjects, show: on("ping", "tcp", "http", "dns"), help: "Host name or address. For a web address, start with https://" },
  { key: "monitor", label: "Monitor", at: "If this fails", type: "choice", options: monitors, show: on("monitor") },
  { key: "container", label: "Container", at: "If this fails", type: "choice", options: containers, show: on("container") },
  { key: "module", label: "Module", at: "If this fails", type: "choice", options: moduleOptions, show: on("module") },
  { key: "port", label: "Port", at: "If this fails", type: "number", show: on("tcp", "container"), help: "For a container, leave it empty to only see whether it runs" },
  { key: "path", label: "Page", at: "If this fails", placeholder: "/", show: (i) => i.check === "container" && !!i.port, help: "Asks for this page, with or without encryption. That also finds a program that hangs but still takes connections" },
  { key: "failures", label: "Tests in a row that must fail", at: "If this fails", type: "number", placeholder: "3" },
  { key: "intervalSeconds", label: "Seconds between tests", at: "If this fails", type: "number", placeholder: "10" },
  { key: "action", label: "What to do otherwise", at: "Then do this", type: "choice", options: () => repairs },
  { key: "restartInterface", label: "Interface", at: "Then do this", type: "choice", options: names("interfaces"), show: does("restart-interface"), help: "An interface that dials, such as PPPoE, dials again. VLANs on the interface are interrupted too" },
  { key: "restartContainer", label: "Container to restart", at: "Then do this", type: "choice", none: "The one it looks at", options: containers, show: does("restart-container") },
  { key: "restartModule", label: "Module to restart", at: "Then do this", type: "choice", none: "The one it looks at", options: moduleOptions, show: does("restart-module") },
  { key: "run", label: "Actions", at: "Then do this", type: "list", only: true, options: actions, show: does("run-actions") },
  { key: "afterwards", label: "Actions when it works again", at: "Then do this", type: "list", only: true, options: actions, help: "After a repair, such as turning the backup off again" },
  { key: "attempts", label: "Attempts before it gives up", at: "If that does not help", type: "number", placeholder: "3", show: (i) => i.action !== "restart-firewall" },
  { key: "waitSeconds", label: "Seconds to wait for the repair to help", at: "If that does not help", type: "number", placeholder: "60", show: (i) => i.action !== "restart-firewall", help: "Doubles with each attempt" },
  { key: "atLast", label: "When no attempt helped", at: "If that does not help", type: "choice", none: "Stop trying, and tell me", options: () => [{ value: "restart-firewall", label: "Restart the whole firewall" }], show: (i) => i.action !== "restart-firewall" },
  { key: "during", label: "Repair only in time ranges", at: "Then do this", type: "list", only: true, options: timeRanges, any: "Always", help: "Such as a maintenance window. It still looks at other times, and waits with the repair" },
  { key: "interface", label: "Send the test out of", type: "choice", none: "Follow the routes", options: names("interfaces"), show: on("ping", "tcp", "http"), more: true },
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
      about="Each one looks at something, and repairs it when it stops working. Attempts are limited, so nothing restarts forever."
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
                {s.next && <p className="mt-1 text-xs text-soft">next repair {when(s.next)}</p>}
              </>
            );
          },
        },
        { head: "What has to work", cell: (i) => (<>{label(checks, i.check)}<p className="text-xs text-soft">{looksAt(i)}</p></>) },
        { head: "Otherwise", cell: (i) => (<>{repairOf(i)}{!!(i.during as string[] | undefined)?.length && <p className="text-xs text-soft">only in {(i.during as string[]).join(", ")}</p>}{i.atLast === "restart-firewall" && <p className="text-xs text-soft">and at last the firewall</p>}</>) },
        {
          head: "Last repair", live: true,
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
  title: "When the firewall hangs",
  fields: [
    { key: "restartOnHang", label: "Restart the firewall when it hangs", type: "check", help: "A watchdog in the hardware, or in Linux if there is none, restarts the machine when Linux, its disk or its services stop answering" },
    { key: "hangSeconds", label: "After this many seconds", type: "number", placeholder: "60", show: (i) => !!i.restartOnHang },
    { key: "restartsPerDay", label: "Most restarts by rules within 24 hours", type: "number", placeholder: "2", help: "Counts for all rules below together" },
  ],
};

function State() {
  const { data, error } = useWatchdog();
  const h = data?.hang;
  if (!h) return <p className="p-5 text-sm text-soft">{error?.message ?? "Loading…"}</p>;
  const [tone, word] = ({ off: ["plain", "off"], starting: ["warn", "starting"], active: ["good", "watching"], paused: ["warn", "paused"], fault: ["bad", "does not work"] } as const)[h.state];
  const rows: [string, string][] = [
    ["Watchdog", h.device ? `${h.device}, ${h.hardware ? "in the hardware" : "in software"}` : "—"],
    ["Last start nobody asked for", h.lastRestart ? `${when(h.lastRestart)}. ${h.lastReason ?? ""}` : "—"],
    ["Restarts by rules in 24 hours", String(data.restarts)],
  ];
  return (
    <div className="space-y-4 p-5">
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
      <PageHead title="Watchdog" about="Repairs by itself what stopped working: restarts an interface, a container, a module or the whole firewall." />
      <div className="grid items-start gap-5 xl:grid-cols-2">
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
