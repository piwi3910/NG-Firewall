import { useQuery } from "@tanstack/react-query";
import { client, take } from "../api";
import { CollectionPage, Words } from "../collection";
import { choices, type Field, type Item } from "../form";
import { making } from "../making";
import { timeRanges } from "../policy";
import { Tag, when } from "../ui";
import { descriptionField, disabledField, nameColumn, nameField, names } from "./collections";
import { dynamicObjects, fixedObjects, learnsIpv6 } from "../objects";
import { live as onFirewall } from "../scope";

const is = (...t: string[]) => (i: Item) => t.includes(String(i.type));
const actions = making((c) => (c.actions ?? []).map((a) => ({ value: a.name })), "actions");
const label = (options: { value: string; label: string }[], v: unknown) => options.find((o) => o.value === v)?.label ?? String(v);

const tests = [
  { value: "ping", label: "Ping a host" },
  { value: "tcp", label: "Connect to a port" },
  { value: "http", label: "Open a web address" },
  { value: "dns", label: "Look up a name" },
  { value: "ups", label: "Power of the UPS" },
];

export function Monitors() {
  const live = useQuery({ queryKey: ["monitors"], queryFn: () => take(client.GET("/status/monitors")), refetchInterval: 5000, enabled: onFirewall });
  return (
    <CollectionPage
      name="monitors"
      noun="monitor"
      title="Monitors"
      about="Regular tests of hosts and services. They can switch a route to its backup gateway and run actions."
      empty="No monitors yet."
      fresh={() => ({ name: "", type: "ping", target: "" })}
      columns={[
        nameColumn,
        {
          head: "State", live: true,
          cell: (i) => {
            const s = live.data?.find((x) => x.name === i.name);
            if (!s || i.disabled) return <Tag>not running</Tag>;
            if (!s.tested) return <Tag>waiting</Tag>;
            return (
              <>
                <Tag tone={s.up ? "good" : "bad"}>{s.up ? "up" : "down"}</Tag>
                {s.since && <p className="mt-1 text-xs text-soft">since {when(s.since)}</p>}
              </>
            );
          },
        },
        { head: "Test", cell: (i) => label(tests, i.type) },
        { head: "Target", cell: (i) => `${i.target ?? ""}${i.port ? ` port ${i.port}` : ""}` },
        {
          head: "Last result", live: true,
          cell: (i) => {
            const s = live.data?.find((x) => x.name === i.name);
            return s?.error ?? (s?.milliseconds === undefined ? "" : `${s.milliseconds.toFixed(1)} ms`);
          },
        },
        { head: "When down", cell: (i) => <Words of={i.onDown} any="nothing" /> },
      ]}
      fields={[
        nameField,
        descriptionField,
        { key: "type", label: "Test", type: "choice", options: () => tests },
        { key: "target", label: "Target", net: {}, options: fixedObjects, show: is("ping", "tcp", "http", "dns"), help: "Host name or address. For a web address, start with https://" },
        { key: "port", label: "Port", type: "number", show: is("tcp") },
        { key: "interface", label: "Send it out of", type: "choice", none: "Follow the routes", options: names("interfaces"), show: is("ping", "tcp", "http"), help: "Choose the interface of the gateway when a route depends on this monitor" },
        { key: "intervalSeconds", label: "Seconds between tests", type: "number", placeholder: "10" },
        { key: "failures", label: "Results in a row before it changes", type: "number", placeholder: "3" },
        { key: "onDown", label: "Actions when it goes down", type: "list", only: true, options: actions },
        { key: "onUp", label: "Actions when it comes back", type: "list", only: true, options: actions },
        disabledField,
      ]}
    />
  );
}

const kinds = [
  { value: "alert", label: "Send an alert" },
  { value: "webhook", label: "Call a web address" },
  { value: "reconnect", label: "Reconnect an interface" },
  { value: "add-address", label: "Add an address to an object" },
  { value: "remove-address", label: "Remove an address from an object" },
];

export const Actions = () => (
  <CollectionPage
    name="actions"
    noun="action"
    title="Actions"
    about="What monitors and schedules can do."
    empty="No actions yet."
    fresh={() => ({ name: "", type: "alert" })}
    columns={[
      nameColumn,
      { head: "What it does", cell: (i) => label(kinds, i.type) },
      { head: "Details", cell: (i) => String(i.interface ?? (i.object ? `${i.address} in ${i.object}` : (i.text ?? ""))) },
    ]}
    fields={[
      nameField,
      descriptionField,
      { key: "type", label: "What it does", type: "choice", options: () => kinds },
      { key: "url", label: "Web address", type: "password", show: is("webhook"), help: "Gets a JSON message. Kept secret, because such addresses often hold a key" },
      { key: "text", label: "Extra text", show: is("alert", "webhook") },
      { key: "interface", label: "Interface", type: "choice", show: is("reconnect"), options: making((c) => c.interfaces.filter((i) => i.type === "pppoe" || i.mode === "dhcp" || learnsIpv6(i)).map((i) => ({ value: i.name })), { kind: "interfaces", with: { type: "pppoe" } }) },
      { key: "object", label: "Object", type: "choice", show: is("add-address", "remove-address"), options: dynamicObjects },
      { key: "address", label: "Address", show: is("add-address", "remove-address"), help: "Host, network or range" },
    ]}
  />
);

const timeField: Field = { key: "time", label: "Time", placeholder: "04:30", help: "Local time of the firewall. Leave empty to repeat, or to run when a time range begins", show: (i) => !i.everyMinutes };

export const Schedules = () => (
  <CollectionPage
    name="schedules"
    noun="schedule"
    title="Schedules"
    about="Actions that run at set times."
    empty="No schedules yet."
    fresh={() => ({ name: "", time: "", actions: [] })}
    columns={[
      nameColumn,
      { head: "When", cell: (i) => (i.everyMinutes ? `every ${i.everyMinutes} minutes` : i.time ? String(i.time) : "when the time range begins") },
      { head: "Days", cell: (i) => <Words of={[...((i.days as string[] | undefined) ?? []), ...((i.during as string[] | undefined) ?? [])]} any="every day" /> },
      { head: "Actions", cell: (i) => <Words of={i.actions} /> },
    ]}
    fields={[
      nameField,
      descriptionField,
      timeField,
      { key: "everyMinutes", label: "Repeat every so many minutes", type: "number", show: (i) => !i.time },
      { key: "days", label: "Days", type: "list", only: true, options: choices("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"), help: "Empty means every day" },
      { key: "during", label: "In time ranges", type: "list", only: true, options: timeRanges, any: "Always", help: "Such as every third Friday. Without a time or minutes, it runs once when the range begins" },
      { key: "actions", label: "Actions", type: "list", only: true, options: actions },
      disabledField,
    ]}
  />
);
