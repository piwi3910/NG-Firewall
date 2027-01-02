import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { type Config, client, take, useDraft, useEdit, useRights } from "../api";
import type { Field, Item } from "../form";
import { radiusServers } from "../objects";
import type { components } from "../schema";
import { live } from "../scope";
import { Button, Cell, duration, Notice, Panel, Table, Tag } from "../ui";
import { texts } from "../texts/wifi";

type Card = components["schemas"]["WifiCard"];
type Found = components["schemas"]["WifiFound"];

export const useWifi = () => useQuery({ queryKey: ["wifi"], queryFn: () => take(client.GET("/status/wifi")), refetchInterval: 5000, enabled: live });

const useScan = (card = "") =>
  useQuery({ queryKey: ["wifi-scan", card], queryFn: () => take(client.POST("/tools/wifi-scan", { body: { interface: card } })), enabled: false, retry: false, staleTime: Infinity });

/** The networks that the last look around found, one for each name. */
export function useNetworks(): Found[] {
  const card = useWifi().data?.find((c) => c.bands.length)?.name;
  const { data = [] } = useScan(card);
  return data.filter((n, i) => n.ssid && data.findIndex((x) => x.ssid === n.ssid) === i);
}

const securities: Record<string, string> = {
  "wpa2-wpa3": "WPA2/WPA3-Personal", wpa3: "WPA3-Personal (SAE)", wpa2: "WPA2-Personal (PSK)", accounts: "WPA2/WPA3-Enterprise (802.1X)", open: "Open",
};
const is = (role: string) => (i: Item) => i.type === "wifi" && i["wifi.role"] === role;
const ap = is("access-point");
const own = (i: Item) => ap(i) && !i.parent;
const wifi = (i: Item) => is("client")(i) || ap(i);
const enterprise = (i: Item) => ap(i) && i["wifi.security"] === "accounts";
const needsPassword = (i: Item) => wifi(i) && !["accounts", "open"].includes(String(i["wifi.security"] ?? ""));

/** Keeps a value that is set but that the card cannot do, so that it stays in sight. */
const keep = (options: { value: string; label: string }[], value: unknown) =>
  value === undefined || value === "" || options.some((o) => o.value === String(value)) ? options : [...options, { value: String(value), label: `${String(value)}: this card can't do that` }];

/** The fields of a Wi-Fi interface. They offer what the cards of this firewall can do. */
export function wifiFields(cards: Card[], found: Found[], countries: { value: string; label: string }[], config: Config | undefined): Field[] {
  const all = config?.interfaces.filter((x) => x.type === "wifi") ?? [];
  const find = (name: unknown) => cards.find((c) => c.name === name);
  // Without a card, as in a shared configuration, everything is offered.
  const card = (i: Item) => find(i.parent || i.name);
  /** Cards that can take one more interface with this role next to what they do. */
  const free = (role: string, i: Item) =>
    all.filter((x) => {
      if (x.parent || x.wifi?.role !== "access-point" || x.name === i.name) return false;
      const c = find(x.name);
      const others = all.filter((o) => o.parent === x.name && o.name !== i.name);
      if (role === "client") return c?.together !== "no" && !others.some((o) => o.wifi?.role === "client");
      return !c || others.filter((o) => o.wifi?.role === "access-point").length + 1 < (c.maxNetworks ?? 1);
    });
  const band = (i: Item) => String(i["wifi.band"] || "5");
  const at = (i: Item) => card(i)?.bands.find((b) => b.band === band(i));
  const known = (i: Item) => card(i)?.country === i["wifi.country"];
  const usable = (i: Item, name: string) => {
    const b = card(i)?.bands.find((x) => x.band === name);
    return !card(i) || Boolean(b?.accessPoint && (!known(i) || b.channels.some((c) => c.accessPoint)));
  };
  const no5 = cards.length > 0 && !cards.some((c) => c.bands.some((b) => b.band === "5" && b.accessPoint));
  return [
    {
      key: "wifi.role",
      label: "Mode", help: texts.wifiRole,
      type: "choice",
      none: "Disabled",
      show: (i) => i.type === "wifi",
      options: (_, i) =>
        [
          { value: "client", label: "Client (station)" },
          { value: "access-point", label: "Access point (AP)" },
        ].filter((o) => o.value === i["wifi.role"] || !cards.length || (find(i.name) ? find(i.name)!.roles.some((r) => r === o.value) : free(o.value, i).length > 0)),
      then: (v) => (v === "client" ? { mode: "dhcp", ipv6Mode: "auto", "wifi.band": undefined, "wifi.channel": undefined, "wifi.width": undefined, "wifi.isolate": undefined, parent: undefined } : { "wifi.fourAddress": undefined, parent: undefined }),
    },
    {
      key: "parent",
      label: "Radio", help: texts.parent,
      type: "choice",
      none: "Primary interface",
      show: (i) => wifi(i) && (Boolean(i.parent) || (!find(i.name) && free(String(i["wifi.role"]), i).length > 0)),
      options: (_, i) => keep(free(String(i["wifi.role"]), i).map((x) => ({ value: x.name, label: `${x.name}, next to its access point` })), i.parent),
      then: (v) => (v ? { "wifi.country": undefined, "wifi.band": undefined, "wifi.channel": undefined, "wifi.width": undefined } : {}),
    },
    { key: "wifi.ssid", label: "SSID", help: texts.wifiSsid, show: wifi, options: (_, i) => (is("client")(i) ? found.map((n) => ({ value: n.ssid, label: `${n.ssid} (${n.band} GHz, ${n.signalDbm ?? "?"} dBm)` })) : []) },
    { key: "wifi.security", label: "Security", type: "choice", none: securities["wpa2-wpa3"], show: wifi, options: (_, i) => Object.entries(securities).filter(([v]) => v !== "wpa2-wpa3" && (v !== "accounts" || ap(i))).map(([value, label]) => ({ value, label })), help: texts.wifiSecurity },
    { key: "wifi.radius", label: "RADIUS server", type: "choice", none: "Default of the firewall", show: enterprise, options: () => [{ value: "built-in", label: "Built-in" }, { value: "remote", label: "Remote" }], then: (v) => (v === "remote" ? {} : { "wifi.radiusServers": undefined }), help: texts.wifiRadius },
    { key: "wifi.radiusServers", label: "Remote RADIUS servers", type: "list", only: true, any: "Default remote servers", show: (i) => enterprise(i) && i["wifi.radius"] === "remote", options: radiusServers, help: texts.wifiRadiusServers },
    { key: "password", label: "Passphrase", type: "password", show: needsPassword, help: texts.password },
    { key: "wifi.country", label: "Regulatory domain (country)", type: "choice", none: "Choose", show: (i) => wifi(i) && !i.parent, options: () => countries, help: texts.wifiCountry },
    {
      key: "wifi.band",
      label: "Band", help: texts.wifiBand,
      type: "choice",
      none: no5 ? "Choose" : "5 GHz",
      show: own,
      then: () => ({ "wifi.channel": undefined, "wifi.width": undefined }),
      options: (_, i) => keep([{ value: "2.4", label: "2.4 GHz" }, { value: "6", label: "6 GHz" }].filter((o) => usable(i, o.value)), i["wifi.band"]),
    },
    {
      key: "wifi.channel",
      label: "Channel", help: texts.wifiChannel,
      type: "choice",
      number: true,
      none: "Automatic",
      show: own,
      options: (_, i) => keep((at(i)?.channels ?? []).filter((c) => c.accessPoint || (!known(i) && !c.radar)).map((c) => ({ value: String(c.number), label: String(c.number) })), i["wifi.channel"]),
    },
    { key: "wifi.width", label: "Channel width", type: "choice", number: true, none: "Automatic", show: own, more: true, options: (_, i) => keep([20, 40, 80, 160].filter((n) => n <= (at(i)?.width ?? (band(i) === "2.4" ? 40 : 160))).map((n) => ({ value: String(n), label: `${n} MHz` })), i["wifi.width"]), help: texts.wifiWidth },
    { key: "wifi.isolate", label: "Client isolation", type: "check", show: ap, help: texts.wifiIsolate },
    { key: "wifi.hidden", label: "Hidden SSID", type: "check", show: wifi, more: true, help: texts.wifiHidden },
    { key: "wifi.fourAddress", label: "4-address mode (WDS)", type: "check", show: (i) => is("client")(i) && (Boolean(i["wifi.fourAddress"]) || card(i)?.fourAddress !== false), more: true, help: texts.wifiFourAddress },
  ];
}

/** What a Wi-Fi interface is set to, after its type. */
export const wifiWords = (i: Item) => {
  const w = (i.wifi ?? {}) as { role?: string; ssid?: string };
  return w.role ? `${w.role === "client" ? " client of" : " access point"} ${w.ssid ?? "?"}${i.parent ? ` on ${String(i.parent)}` : ""}` : ", not set up";
};

/** What a card does now, for the list of interfaces. */
export const WifiState = ({ card }: { card: Card | NonNullable<Card["client"]> }) => (
  <>
    <Tag tone={card.active ? "good" : card.problem ? "bad" : "plain"}>{card.state}</Tag>
    {card.ssid && <p className="mt-1 text-xs text-soft">{[card.ssid, card.signalDbm === undefined ? "" : `${card.signalDbm} dBm`].filter(Boolean).join(", ")}</p>}
    {card.active && card.channel && <p className="mt-1 text-xs text-soft">{card.band} GHz, channel {card.channel}, {card.width} MHz wide</p>}
    {card.problem && <p className="mt-1 max-w-sm text-xs text-bad">{card.problem}</p>}
  </>
);

const speed = (d: { receiveMbps?: number; sendMbps?: number }) => (d.receiveMbps === undefined && d.sendMbps === undefined ? "—" : `${d.receiveMbps ?? "—"} / ${d.sendMbps ?? "—"} Mbit/s`);

/** The cards of the firewall, who is connected, and the networks around. */
export function WifiPanels() {
  const { data: cards = [] } = useWifi();
  const config = useDraft().data?.config;
  const { operate } = useRights();
  const edit = useEdit();
  const looker = cards.find((c) => c.bands.length);
  const scan = useScan(looker?.name);
  if (!cards.length) return null;
  const unused = cards.filter((c) => config?.interfaces.find((i) => i.name === c.name)?.type === "ethernet");
  const devices = cards.flatMap((c) => (c.networks ?? []).flatMap((n) => n.devices.map((d) => ({ ...d, ssid: n.ssid }))));
  return (
    <div className="mt-4 space-y-4">
      {unused.map((c) => (
        <Notice key={c.name} tone="info">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span>{c.name} is a Wi-Fi card, but is set up as a port. As Wi-Fi it can join a network or make one.</span>
            {operate && <Button onClick={() => edit.mutate((x) => { x.interfaces.find((i) => i.name === c.name)!.type = "wifi"; })}>Configure</Button>}
          </div>
        </Notice>
      ))}
      <Panel title="Radios">
        <Table head={["Radio", "Supported modes", "Maximum SSIDs", "AP bands", "Regulatory domain"]} empty="">
          {cards.map((c) => (
            <tr key={c.name}>
              <Cell>
                <span className="font-mono">{c.name}</span>
                <p className="text-xs text-soft">{[c.driver, c.device].filter(Boolean).join(", ")}</p>
                {c.problem && <p className="mt-1 max-w-sm text-xs text-bad">{c.problem}</p>}
              </Cell>
              <Cell>
                {c.roles.map((r) => (r === "client" ? "client" : "access point")).join(", ") || "—"}
                {c.together && c.together !== "no" && <p className="text-xs text-soft">both at once{c.together === "same-channel" && ", on one channel"}</p>}
              </Cell>
              <Cell>{c.maxNetworks || "—"}</Cell>
              <Cell>
                {c.bands.map((b) => {
                  const free = b.accessPoint ? b.channels.filter((x) => x.accessPoint).length : 0;
                  return (
                    <p key={b.band}>
                      {b.band} GHz: {free ? `${free} channels, up to ${b.width} MHz wide` : <span className="text-soft">{!b.accessPoint ? "only as a client" : c.country === "00" ? "choose a country first" : "not in this country"}</span>}
                    </p>
                  );
                })}
              </Cell>
              <Cell>{c.country === "00" ? "no country chosen" : (c.country ?? "—")}</Cell>
            </tr>
          ))}
        </Table>
      </Panel>
      {devices.length > 0 && (
        <Panel title="Associated clients">
          <Table head={["Device", "Network", "Signal (RSSI)", "RX / TX rate", "Connected"]} empty="">
            {devices.map((d) => (
              <tr key={d.mac}>
                <Cell className="font-mono">{d.mac}</Cell>
                <Cell>{d.ssid}</Cell>
                <Cell>{d.signalDbm === undefined ? "—" : `${d.signalDbm} dBm`}</Cell>
                <Cell>{speed(d)}</Cell>
                <Cell>{d.connectedSeconds === undefined ? "—" : duration(d.connectedSeconds)}</Cell>
              </tr>
            ))}
          </Table>
        </Panel>
      )}
      {looker && operate && (
        <Panel title="Site survey" about={{ doc: "wifi", text: "Scans for networks in range, with their signal strength and channels. Use it to find a free channel, or a network that the card can join as a client. It can interrupt the access point for some seconds." }}>
          <div className="flex flex-wrap items-center gap-3 p-4">
            <Button disabled={scan.isFetching} onClick={() => void scan.refetch()}>
              <Search size={16} /> {scan.isFetching ? "Scanning…" : "Scan"}
            </Button>
          </div>
          {scan.error && <Notice tone="bad">{scan.error.message}</Notice>}
          {scan.data && (
            <Table head={["Network", "Signal (RSSI)", "Band", "Channel", "Security"]} empty="No network in reach.">
              {scan.data.map((n) => (
                <tr key={n.accessPoint}>
                  <Cell>
                    {n.ssid || <span className="text-soft">hidden</span>}
                    <p className="font-mono text-xs text-soft">{n.accessPoint}</p>
                  </Cell>
                  <Cell>{n.signalDbm === undefined ? "—" : `${n.signalDbm} dBm`}</Cell>
                  <Cell>{n.band} GHz</Cell>
                  <Cell>{n.channel}</Cell>
                  <Cell>{n.security}</Cell>
                </tr>
              ))}
            </Table>
          )}
        </Panel>
      )}
    </div>
  );
}
