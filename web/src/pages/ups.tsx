import { useQuery } from "@tanstack/react-query";
import { client, take, useDraft, useHardware } from "../api";
import type { Item } from "../form";
import { Notice, PageHead, Panel, Tag } from "../ui";
import { type Part, Section } from "./system";
import { fixedObjects } from "../objects";

const by = (kind: string) => (i: Item) => i.connection === kind;
const any = (i: Item) => Boolean(i.connection);

const settings = (usb: boolean): Part => ({
  key: "ups",
  title: "Settings",
  fields: [
    {
      key: "connection",
      label: "Where the UPS is connected",
      type: "choice",
      none: "No UPS",
      options: (_, i) => [
        ...(usb || i.connection === "usb" ? [{ value: "usb", label: "To this firewall, with a USB cable" }] : []),
        { value: "network", label: "To another machine that shares it, such as a NAS" },
      ],
      help: usb ? undefined : "For a UPS with a USB cable, connect it to the firewall first. It then shows here",
    },
    {
      key: "driver",
      label: "Kind of UPS",
      type: "choice",
      none: "Usual (APC, Eaton, CyberPower and most others)",
      options: () => [{ value: "nutdrv_qx", label: "Simple brands that speak Megatec or Voltronic" }],
      show: by("usb"),
      help: "Try the other one when the UPS does not answer",
    },
    { key: "server", label: "Address of that machine", net: {}, options: fixedObjects, placeholder: "192.168.1.5", show: by("network"), help: "It must share the UPS with NUT, which most NAS systems can" },
    { key: "name", label: "Name of the UPS there", placeholder: "ups", show: by("network") },
    { key: "username", label: "User name", show: by("network"), help: "Only if that machine asks for one" },
    { key: "password", label: "Password", type: "password", show: by("network") },
    { key: "shutdownPercent", label: "Shut down when the battery has this many percent left", type: "number", placeholder: "20", show: any, help: "0 ignores the percentage" },
    { key: "shutdownMinutes", label: "Shut down when the battery lasts this many more minutes", type: "number", placeholder: "5", show: any, help: "0 ignores the time" },
    { key: "onlyWarn", label: "Never shut down, only send alerts", type: "check", show: any },
    { key: "keepOutlets", label: "Leave the outlets of the UPS on after shutting down", type: "check", show: by("usb"), help: "Otherwise the UPS switches them off, and on again when the power is back, so that the firewall starts by itself. Other equipment on the UPS goes off too" },
  ],
});

function State() {
  const { data: s, error } = useQuery({ queryKey: ["ups"], queryFn: () => take(client.GET("/status/ups")), refetchInterval: 3000 });
  if (!s) return <p className="p-5 text-sm text-soft">{error?.message ?? "Loading…"}</p>;
  if (!s.configured) return <p className="p-5 text-sm text-soft">No UPS is set up in the running configuration.</p>;
  const rows: [string, string | undefined][] = [
    ["Model", s.model],
    ["Battery", s.batteryPercent === undefined ? undefined : `${s.batteryPercent}%`],
    ["Lasts", s.runtimeSeconds === undefined ? undefined : `${Math.floor(s.runtimeSeconds / 60)} minutes`],
    ["Load", s.loadPercent === undefined ? undefined : `${s.loadPercent}%`],
    ["Input", s.inputVoltage === undefined ? undefined : `${s.inputVoltage} V`],
  ];
  return (
    <div className="space-y-5 p-5">
      {s.shuttingDown && <Notice tone="bad">The battery is nearly empty. The firewall shuts down.</Notice>}
      {s.replaceBattery && <Notice tone="warn">The UPS asks for a new battery.</Notice>}
      {s.error && <Notice tone="bad">{s.error}</Notice>}
      <div className="flex flex-wrap gap-2">
        {!s.answers && <Tag tone="bad">no answer</Tag>}
        {s.onBattery !== undefined && <Tag tone={s.onBattery ? "bad" : "good"}>{s.onBattery ? "power is out" : "power is on"}</Tag>}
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
      <PageHead title="Battery backup" about="Watches a UPS, tells you about power cuts, and shuts the firewall down before the battery is empty." />
      <div className="grid items-start gap-5 xl:grid-cols-2">
        <Section part={settings(can("ups"))} config={data.config} />
        <Panel title="State">
          <State />
        </Panel>
      </div>
    </>
  );
}
