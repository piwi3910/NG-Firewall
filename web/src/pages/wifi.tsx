import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { client, take, useDraft, useEdit, useRights } from "../api";
import type { Field, Item } from "../form";
import type { components } from "../schema";
import { live } from "../scope";
import { Button, Cell, duration, Notice, Panel, Table, Tag } from "../ui";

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
  "wpa2-wpa3": "Password, WPA2 and WPA3", wpa3: "Password, only WPA3", wpa2: "Password, only WPA2", accounts: "An account for everybody (Enterprise)", open: "Open, no password",
};
const is = (role: string) => (i: Item) => i.type === "wifi" && i["wifi.role"] === role;
const ap = is("access-point");
const own = (i: Item) => ap(i) && !i.parent;
const wifi = (i: Item) => is("client")(i) || ap(i);
const needsPassword = (i: Item) => wifi(i) && !["accounts", "open"].includes(String(i["wifi.security"] ?? ""));

/** The fields of a Wi-Fi interface. */
export function wifiFields(cards: Card[], found: Found[], countries: { value: string; label: string }[], sending: string[]): Field[] {
  const band = (i: Item) => String(i["wifi.band"] || "5");
  const card = (i: Item) => cards.find((c) => c.name === i.name);
  return [
    {
      key: "wifi.role",
      label: "What the card does",
      type: "choice",
      none: "Nothing, it is off",
      show: (i) => i.type === "wifi",
      options: () => [
        { value: "client", label: "Client: joins a Wi-Fi network" },
        { value: "access-point", label: "Access point: makes a Wi-Fi network" },
      ],
      then: (v) => (v === "client" ? { mode: "dhcp", ipv6Mode: "auto", "wifi.band": undefined, "wifi.channel": undefined, "wifi.width": undefined, "wifi.isolate": undefined, parent: undefined } : { "wifi.fourAddress": undefined }),
    },
    {
      key: "parent",
      label: "Card",
      type: "choice",
      none: "This is the card itself",
      show: (i) => ap(i) && (Boolean(i.parent) || sending.some((n) => n !== i.name)),
      options: (c, item) => c.interfaces.filter((x) => x.type === "wifi" && !x.parent && x.wifi?.role === "access-point" && x.name !== item.name).map((x) => ({ value: x.name, label: `${x.name}, as one more network` })),
      then: (v) => (v ? { "wifi.country": undefined, "wifi.band": undefined, "wifi.channel": undefined, "wifi.width": undefined } : {}),
      help: "One card can send several networks, if it is able to",
    },
    { key: "wifi.ssid", label: "Name of the network (SSID)", show: wifi, options: (_, i) => (is("client")(i) ? found.map((n) => ({ value: n.ssid, label: `${n.ssid} (${n.band} GHz, ${n.signalDbm ?? "?"} dBm)` })) : []) },
    { key: "wifi.security", label: "Security", type: "choice", none: securities["wpa2-wpa3"], show: wifi, options: (_, i) => Object.entries(securities).filter(([v]) => v !== "wpa2-wpa3" && (v !== "accounts" || ap(i))).map(([value, label]) => ({ value, label })), help: "6 GHz needs WPA3. Accounts are on the page Wi-Fi accounts" },
    { key: "password", label: "Password of the network", type: "password", show: needsPassword, help: "8 to 63 characters" },
    { key: "wifi.country", label: "Country", type: "choice", none: "Choose", show: (i) => own(i) || is("client")(i), options: () => countries, help: "Decides which channels are allowed" },
    {
      key: "wifi.band",
      label: "Band",
      type: "choice",
      none: "5 GHz",
      show: own,
      options: (_, i) => [{ value: "2.4", label: "2.4 GHz: reaches further, slower" }, { value: "6", label: "6 GHz: fastest, only new devices" }].filter((o) => !card(i) || card(i)!.bands.some((b) => b.band === o.value)),
    },
    {
      key: "wifi.channel",
      label: "Channel",
      type: "number",
      placeholder: "Automatic",
      show: own,
      below: (i) => {
        const b = card(i)?.bands.find((x) => x.band === band(i));
        const free = b?.channels.filter((c) => c.accessPoint).map((c) => c.number) ?? [];
        return b && <p className="mt-1 text-xs text-soft">{free.length ? `This card can use ${free.join(", ")}. The country can change this` : "This card cannot be an access point on this band now. The country can change this"}</p>;
      },
    },
    { key: "wifi.width", label: "Width of the channel", type: "number", placeholder: "Automatic", show: own, more: true, help: "20, 40, 80 or 160 MHz. Wider is faster, and disturbs more neighbors" },
    { key: "wifi.isolate", label: "Keep devices on this network apart", type: "check", show: ap, help: "For guests" },
    { key: "wifi.hidden", label: "The name of the network is hidden", type: "check", show: wifi, more: true, help: "This does not protect it" },
    { key: "wifi.fourAddress", label: "Can be in a bridge (4-address mode)", type: "check", show: is("client"), more: true, help: "Only when the other access point has this too, often called WDS. Without it, use an address and a zone of its own" },
  ];
}

/** What a Wi-Fi interface is set to, after its type. */
export const wifiWords = (i: Item) => {
  const w = (i.wifi ?? {}) as { role?: string; ssid?: string };
  return w.role ? `${w.role === "client" ? " client of" : " access point"} ${w.ssid ?? "?"}${i.parent ? ` on ${String(i.parent)}` : ""}` : ", not set up";
};

/** What a card does now, for the list of interfaces. */
export const WifiState = ({ card }: { card: Card }) => (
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
    <div className="mt-6 space-y-6">
      {unused.map((c) => (
        <Notice key={c.name} tone="info">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span>{c.name} is a Wi-Fi card, but is set up as a port. As Wi-Fi it can join a network or make one.</span>
            {operate && <Button onClick={() => edit.mutate((x) => { x.interfaces.find((i) => i.name === c.name)!.type = "wifi"; })}>Use it as Wi-Fi</Button>}
          </div>
        </Notice>
      ))}
      <Panel title="Wi-Fi cards">
        <Table head={["Card", "Can be", "Networks at a time", "Bands for an access point", "Country rules"]} empty="">
          {cards.map((c) => (
            <tr key={c.name}>
              <Cell>
                <span className="font-mono">{c.name}</span>
                <p className="text-xs text-soft">{[c.driver, c.device].filter(Boolean).join(", ")}</p>
                {c.problem && <p className="mt-1 max-w-sm text-xs text-bad">{c.problem}</p>}
              </Cell>
              <Cell>{c.roles.map((r) => (r === "client" ? "client" : "access point")).join(", ") || "—"}</Cell>
              <Cell>{c.maxNetworks || "—"}</Cell>
              <Cell>
                {c.bands.map((b) => {
                  const free = b.channels.filter((x) => x.accessPoint).length;
                  return (
                    <p key={b.band}>
                      {b.band} GHz: {free ? `${free} channels, up to ${b.width} MHz wide` : <span className="text-soft">only as a client</span>}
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
        <Panel title="Devices on our Wi-Fi">
          <Table head={["Device", "Network", "Signal", "Speed in / out", "Connected"]} empty="">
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
        <Panel title="Wi-Fi networks around">
          <div className="flex flex-wrap items-center gap-3 p-4">
            <Button disabled={scan.isFetching} onClick={() => void scan.refetch()}>
              <Search size={16} /> {scan.isFetching ? "Looking around…" : "Look around"}
            </Button>
            <span className="text-sm text-soft">Shows which networks a client can join, and which channels the neighbors use.</span>
          </div>
          {scan.error && <Notice tone="bad">{scan.error.message}</Notice>}
          {scan.data && (
            <Table head={["Network", "Signal", "Band", "Channel", "Security"]} empty="No network in reach.">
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
