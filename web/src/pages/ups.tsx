import { useQuery } from "@tanstack/react-query";
import { client, take, useDraft, useHardware } from "../api";
import type { Item } from "../form";
import { Notice, PageHead, Panel, Tag } from "../ui";
import { type Part, Section } from "./system";
import { fixedObjects } from "../objects";
import { texts } from "../texts/ups";

const by = (kind: string) => (i: Item) => i.connection === kind;
const snmp = (...versions: string[]) => (i: Item) => i.connection === "snmp" && versions.includes(String(i.snmpVersion || "v3"));
const any = (i: Item) => Boolean(i.connection);

const settings = (usb: boolean): Part => ({
  key: "ups",
  title: "Settings",
  fields: [
    {
      key: "connection",
      label: "Connection",
      type: "choice",
      none: "None",
      options: (_, i) => [
        ...(usb || i.connection === "usb" ? [{ value: "usb", label: "USB" }] : []),
        { value: "snmp", label: "SNMP" },
        { value: "network", label: "NUT server (remote)" },
      ],
      help: texts.connection,
    },
    {
      key: "driver",
      label: "Driver",
      type: "choice",
      none: "USB HID (usbhid-ups)",
      options: () => [{ value: "nutdrv_qx", label: "Megatec/Voltronic Q1 (nutdrv_qx)" }],
      show: by("usb"),
      help: texts.driver,
    },
    { key: "server", label: "NUT server address", net: {}, options: fixedObjects, placeholder: "192.168.1.5", show: by("network"), help: texts.server },
    { key: "name", label: "UPS name", help: texts.name, placeholder: "ups", show: by("network") },
    { key: "username", label: "Username", show: by("network"), help: texts.username },
    { key: "password", label: "Password", help: texts.password, type: "password", show: by("network") },
    { key: "server", label: "UPS address", net: {}, options: fixedObjects, placeholder: "192.168.1.6", show: by("snmp"), help: texts.server2 },
    {
      key: "snmpVersion",
      label: "SNMP version",
      type: "choice",
      none: "v3",
      options: () => [{ value: "v1", label: "v1" }, { value: "v2c", label: "2c" }],
      show: by("snmp"),
      help: texts.snmpVersion,
    },
    { key: "community", label: "Community", type: "password", show: snmp("v1", "v2c"), help: texts.community },
    { key: "username", label: "SNMPv3 username", show: snmp("v3"), help: texts.username2 },
    { key: "password", label: "Password", type: "password", show: snmp("v3"), help: texts.password2 },
    {
      key: "authentication",
      label: "Authentication protocol", help: texts.authentication,
      type: "choice",
      none: "SHA",
      options: () => [["sha-256", "SHA-256"], ["sha-384", "SHA-384"], ["sha-512", "SHA-512"], ["md5", "MD5"]].map(([value, label]) => ({ value: value!, label })),
      show: snmp("v3"),
    },
    {
      key: "encryption",
      label: "Privacy protocol",
      type: "choice",
      none: "AES",
      options: () => [["aes-192", "AES-192"], ["aes-256", "AES-256"], ["des", "DES"], ["none", "None"]].map(([value, label]) => ({ value: value!, label })),
      show: snmp("v3"),
      help: texts.encryption,
    },
    { key: "encryptionPassword", label: "Privacy password", type: "password", show: (i) => snmp("v3")(i) && i.encryption !== "none", help: texts.encryptionPassword },
    { key: "shutdownPercent", label: "Shutdown at battery charge (%)", type: "number", placeholder: "20", show: any, help: texts.shutdownPercent },
    { key: "shutdownMinutes", label: "Shutdown at remaining runtime (minutes)", type: "number", placeholder: "5", show: any, help: texts.shutdownMinutes },
    { key: "onlyWarn", label: "Alert only, no shutdown", help: texts.onlyWarn, type: "check", show: any },
    { key: "keepOutlets", label: "Keep UPS output on after shutdown", type: "check", show: by("usb"), help: texts.keepOutlets },
  ],
});

function State() {
  const { data: s, error } = useQuery({ queryKey: ["ups"], queryFn: () => take(client.GET("/status/ups")), refetchInterval: 3000 });
  if (!s) return <p className="p-4 text-sm text-soft">{error?.message ?? "Loading…"}</p>;
  if (!s.configured) return <p className="p-4 text-sm text-soft">No UPS is set up in the running configuration.</p>;
  const rows: [string, string | undefined][] = [
    ["Model", s.model],
    ["Battery charge", s.batteryPercent === undefined ? undefined : `${s.batteryPercent}%`],
    ["Estimated runtime", s.runtimeSeconds === undefined ? undefined : `${Math.floor(s.runtimeSeconds / 60)} minutes`],
    ["Load", s.loadPercent === undefined ? undefined : `${s.loadPercent}%`],
    ["Input voltage", s.inputVoltage === undefined ? undefined : `${s.inputVoltage} V`],
  ];
  return (
    <div className="space-y-4 p-4">
      {s.shuttingDown && <Notice tone="bad">The battery is nearly empty. The firewall shuts down.</Notice>}
      {s.replaceBattery && <Notice tone="warn">The UPS asks for a new battery.</Notice>}
      {s.error && <Notice tone="bad">{s.error}</Notice>}
      <div className="flex flex-wrap gap-2">
        {!s.answers && <Tag tone="bad">no communication</Tag>}
        {s.onBattery !== undefined && <Tag tone={s.onBattery ? "bad" : "good"}>{s.onBattery ? "on battery" : "online"}</Tag>}
      </div>
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm">
        {rows.filter(([, v]) => v !== undefined).map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-soft">{k}</dt>
            <dd>{v}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export function Ups() {
  const { data, error } = useDraft();
  const { can } = useHardware();
  if (!data) return <p className="text-soft">{error?.message ?? "Loading…"}</p>;
  return (
    <>
      <PageHead title="UPS" about={texts.ups} />
      <div className="space-y-4">
        <Section part={settings(can("ups"))} config={data.config} />
        <Panel title="State">
          <State />
        </Panel>
      </div>
    </>
  );
}
