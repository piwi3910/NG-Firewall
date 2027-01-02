import { useQuery } from "@tanstack/react-query";
import { client, type Config, take } from "../api";
import { CollectionPage, listOf, Words } from "../collection";
import { choices, type Field, type Item } from "../form";
import { making } from "../making";
import { timeRanges } from "../policy";
import { Tag, when } from "../ui";
import { descriptionField, disabledField, nameColumn, nameField, names } from "./collections";
import { dynamicObjects, fixedObjects, learnsIpv6, ports } from "../objects";
import type { components } from "../schema";
import { live as onFirewall } from "../scope";
import { texts } from "../texts/monitoring";
import { useControllers } from "./switches";

type Controller = components["schemas"]["ControllerStatus"];

const is = (...t: string[]) => (i: Item) => t.includes(String(i.type));
const actions = making((c) => (c.actions ?? []).map((a) => ({ value: a.name })), "actions");
const label = (options: { value: string; label: string }[], v: unknown) => options.find((o) => o.value === v)?.label ?? String(v);

const tests = [
  { value: "ping", label: "ICMP echo (ping)" },
  { value: "tcp", label: "TCP connect" },
  { value: "http", label: "HTTP request" },
  { value: "dns", label: "DNS query" },
  { value: "ups", label: "UPS power" },
];

export function Monitors() {
  const live = useQuery({ queryKey: ["monitors"], queryFn: () => take(client.GET("/status/monitors")), refetchInterval: 5000, enabled: onFirewall });
  return (
    <CollectionPage
      name="monitors"
      noun="monitor"
      title="Monitors"
      about={texts.monitors}
      empty="No monitors yet."
      fresh={() => ({ name: "", type: "ping", target: "" })}
      columns={[
        nameColumn,
        {
          head: "State", live: true,
          cell: (i) => {
            const s = live.data?.find((x) => x.name === i.name);
            if (!s || i.disabled) return <Tag>not running</Tag>;
            if (!s.tested) return <Tag>pending</Tag>;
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
        { head: "Actions on failure", cell: (i) => <Words of={i.onDown} any="nothing" /> },
      ]}
      fields={[
        nameField,
        descriptionField,
        { key: "type", label: "Test", help: texts.type, type: "choice", options: () => tests },
        { key: "target", label: "Target", net: {}, options: fixedObjects, show: is("ping", "tcp", "http", "dns"), help: texts.target },
        { key: "port", label: "Port", help: texts.port, type: "number", show: is("tcp") },
        { key: "interface", label: "Source interface", type: "choice", none: "Routing table", options: names("interfaces"), show: is("ping", "tcp", "http"), help: texts.interface },
        { key: "intervalSeconds", label: "Interval (seconds)", help: texts.intervalSeconds, type: "number", placeholder: "10" },
        { key: "failures", label: "Failure and recovery threshold", help: texts.failures, type: "number", placeholder: "3" },
        { key: "onDown", label: "Actions on failure", help: texts.onDown, type: "list", only: true, options: actions },
        { key: "onUp", label: "Actions on recovery", help: texts.onUp, type: "list", only: true, options: actions },
        disabledField,
      ]}
    />
  );
}

const kinds = [
  { value: "alert", label: "Alert" },
  { value: "webhook", label: "Webhook" },
  { value: "reconnect", label: "Reconnect an interface" },
  { value: "add-address", label: "Add an address to an object" },
  { value: "remove-address", label: "Remove an address from an object" },
  { value: "turn-on", label: "Enable a configuration item" },
  { value: "turn-off", label: "Disable a configuration item" },
  { value: "device-interface-on", label: "Enable an interface of a linked device" },
  { value: "device-interface-off", label: "Disable an interface of a linked device" },
  { value: "device-reboot", label: "Reboot a linked device" },
];

/** What an action can turn on and off: the list it is in, and the property that names it there. */
const switched: Record<string, { label: string; list: string; key?: string }> = {
  interface: { label: "Interface", list: "interfaces" },
  policy: { label: "Policy", list: "policies" },
  standard: { label: "Zone defaults", list: "standards" },
  "network-translation": { label: "1:1 NAT (NETMAP)", list: "networkTranslations" },
  "tagging-rule": { label: "Tagging rule", list: "tagging" },
  route: { label: "Static route", list: "routes", key: "destination" },
  "dhcp-server": { label: "DHCP server", list: "dhcp", key: "interface" },
  "dhcp-relay": { label: "DHCP relay", list: "dhcpRelay", key: "interface" },
  "dns-host": { label: "Local DNS record", list: "dns.hosts" },
  "sdwan-line": { label: "WAN link", list: "sdwan.lines" },
  "sdwan-site": { label: "SD-WAN site", list: "sdwan.sites" },
  "sdwan-steering": { label: "SD-WAN steering rule", list: "sdwan.steering" },
  shaping: { label: "Bufferbloat control (SQM)", list: "shaping", key: "interface" },
  "dynamic-dns": { label: "Dynamic DNS name", list: "dynamicDns" },
  container: { label: "Container", list: "containers" },
  "virtual-machine": { label: "Virtual machine", list: "virtualMachines" },
  monitor: { label: "Monitor", list: "monitors" },
  schedule: { label: "Schedule", list: "schedules" },
  "watchdog-rule": { label: "Watchdog rule", list: "watchdog.rules" },
  "radius-client": { label: "RADIUS client", list: "radiusClients" },
  "network-account": { label: "802.1X account", list: "networkAccounts" },
  "ssh-server": { label: "SSH server", list: "sshServers" },
  "dns-list": { label: "List of the DNS filter", list: "dnsFilter.lists" },
  "ai-model": { label: "AI model", list: "aiGateway.models" },
  "ai-rule": { label: "Model routing rule", list: "aiGateway.rules" },
};
const inList = (c: Config, i: Item) => {
  const s = switched[String(i.kind)];
  return s ? listOf(c, s.list).map((x) => ({ value: String(x[s.key ?? "name"]) })) : [];
};
const toInterface = is("device-interface-on", "device-interface-off");
const toDevice = is("device-interface-on", "device-interface-off", "device-reboot");
/** Those whose API cannot do it. */
const cannot = (i: Item) => (toInterface(i) ? ["aruba"] : ["snmp", "sonic"]);

/** What a linked device tells about itself, for the menus of an action. */
const interfacesAt = (all: Controller[], i: Item) => {
  const s = all.find((x) => x.name === i.controller);
  return (s?.interfaces ?? [])
    .filter((x) => x.id === i.deviceInterface || i.type !== "device-interface-off" || !x.locked)
    .map((x) => ({ value: x.id, label: [s!.equipment.length > 1 && s!.equipment.find((e) => e.mac === x.equipment)?.name, x.name].filter(Boolean).join(" · ") }));
};
const devicesAt = (all: Controller[], i: Item) => (all.find((x) => x.name === i.controller)?.equipment ?? []).filter((e) => e.canReboot).map((e) => ({ value: e.mac, label: e.name }));

const detail = (i: Item) => (i.controller ? `${i.deviceInterface ?? i.device ?? ""} ${i.deviceInterface || i.device ? "on " : ""}${i.controller}` : i.kind ? `${switched[String(i.kind)]?.label ?? i.kind} ${i.item ?? ""}` : String(i.interface ?? (i.object ? `${i.address} in ${i.object}` : (i.text ?? ""))));

export function Actions() {
  const linked = useControllers().data ?? [];
  const known = (i: Item) => interfacesAt(linked, i).length > 0;
  return (
  <CollectionPage
    name="actions"
    noun="action"
    title="Actions"
    about={texts.actions}
    empty="No actions yet."
    fresh={() => ({ name: "", type: "alert" })}
    columns={[
      nameColumn,
      { head: "Type", cell: (i) => label(kinds, i.type) },
      { head: "Details", cell: (i) => ((s) => (s ? `${s.label} on ${i.controller}` : detail(i)))([...interfacesAt(linked, i), ...devicesAt(linked, i)].find((o) => o.value === (i.deviceInterface ?? i.device))) },
    ]}
    fields={[
      nameField,
      descriptionField,
      { key: "type", label: "Type", help: texts.type2, type: "choice", options: () => kinds },
      { key: "url", label: "URL", type: "password", show: is("webhook"), help: texts.url },
      { key: "text", label: "Message", help: texts.text, show: is("alert", "webhook") },
      { key: "interface", label: "Interface", help: texts.interface2, type: "choice", show: is("reconnect"), options: making((c) => ports(c, c.interfaces.filter((i) => i.type === "pppoe" || i.mode === "dhcp" || learnsIpv6(i))), { kind: "interfaces", with: { type: "pppoe" } }) },
      { key: "object", label: "Object", help: texts.object, type: "choice", show: is("add-address", "remove-address"), options: dynamicObjects },
      { key: "address", label: "Address", show: is("add-address", "remove-address"), help: texts.address },
      {
        key: "kind",
        label: "Item type", help: texts.kind,
        type: "choice",
        show: is("turn-on", "turn-off"),
        // Only what this firewall has, or there is nothing to pick below.
        options: (c, i) => Object.entries(switched).filter(([value]) => value === i.kind || inList(c, { kind: value }).length > 0).map(([value, s]) => ({ value, label: s.label })),
        then: () => ({ item: "" }),
      },
      { key: "item", label: "Item", type: "choice", show: (i) => is("turn-on", "turn-off")(i) && !!i.kind, options: inList, help: texts.item },
      { key: "controller", label: "Controller or device", type: "choice", help: texts.controller, show: toDevice, options: (c, i) => (c.controllers ?? []).filter((x) => !cannot(i).includes(x.type)).map((x) => ({ value: x.name })), then: () => ({ deviceInterface: undefined, device: undefined }) },
      { key: "deviceInterface", label: "Interface", type: "choice", help: texts.deviceInterface, show: (i) => toInterface(i) && known(i), options: (_, i) => interfacesAt(linked, i) },
      { key: "deviceInterface", label: "Interface", show: (i) => toInterface(i) && !!i.controller && !known(i), help: texts.deviceInterface },
      { key: "device", label: "Device", type: "choice", help: texts.device, none: "The only one", show: (i) => is("device-reboot")(i) && devicesAt(linked, i).length > 1, options: (_, i) => devicesAt(linked, i) },
    ]}
  />
  );
}

const timeField: Field = { key: "time", label: "Time", placeholder: "04:30", help: texts.time, show: (i) => !i.everyMinutes };

export const Schedules = () => (
  <CollectionPage
    name="schedules"
    noun="schedule"
    title="Schedules"
    empty="No schedules yet."
    fresh={() => ({ name: "", time: "", actions: [] })}
    columns={[
      nameColumn,
      { head: "When", cell: (i) => (i.everyMinutes ? `every ${i.everyMinutes} minutes` : i.time ? String(i.time) : "at the start of the time range") },
      { head: "Days", cell: (i) => <Words of={[...((i.days as string[] | undefined) ?? []), ...((i.during as string[] | undefined) ?? [])]} any="every day" /> },
      { head: "Actions", cell: (i) => <Words of={i.actions} /> },
    ]}
    fields={[
      nameField,
      descriptionField,
      timeField,
      { key: "everyMinutes", label: "Repeat interval (minutes)", help: texts.everyMinutes, type: "number", show: (i) => !i.time },
      { key: "days", label: "Days", type: "list", only: true, options: choices("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"), help: texts.days },
      { key: "during", label: "Schedule", type: "list", only: true, options: timeRanges, any: "Always", help: texts.during },
      { key: "actions", label: "Actions", help: texts.actions2, type: "list", only: true, options: actions },
      disabledField,
    ]}
  />
);
