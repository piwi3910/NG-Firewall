import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import type { Config } from "../api";
import { client, take, useCards, useDraft, useHardware, useInterfaces } from "../api";
import { CollectionPage, type Column, Words } from "../collection";
import { choices, type Field, type Item } from "../form";
import { making } from "../making";
import { PortIcon } from "../ports";
import type { components } from "../schema";
import { Cell, Dialog, Notice, Panel, Table, Tag, when } from "../ui";
import { type DeviceKind, kindOptions, kinds, systemOptions, systems } from "./found";
import { JoinedPanels } from "./joined";
import { RoutingTable } from "./routes";
import { spanningFields, spanningOut, SpanningTree } from "./spanning";
import { type Part, Section } from "./system";
import { useNetworks, useWifi, wifiWords, wifiFields, WifiPanels, WifiState } from "./wifi";
import { plannedIn } from "../ipam";
import { knownAddresses, knownOptions, useKnownAddresses } from "../known";
import { devices, fixedObjects, ipOf, ipv6Mode, ipv6Modes, learnsIpv6, monitors, people, ports } from "../objects";
import { ofInterface, useNetworks as useNetworksHere } from "../networks";
import { live as onFirewall } from "../scope";
import { isJoined, isMember, isVpn, moveToZone, pageOfTunnel, publishes } from "../tunnels";
import type { About } from "../help";
import { texts } from "../texts/collections";
import { texts as center } from "../texts/threatcenter";
import { useFeeds } from "../feeds";
import { BootFiles, bootFields, optionsField, orThisFirewall } from "../dhcp";
import { texts as sqmTexts } from "../texts/sqm";
import { saveSqm, sqmOf, sqmProblem, withoutSqm } from "../sqm";

/** Controllers of which the firewall only reads. */
const readOnlyMakers = ["snmp", "aruba", "ruckus"];

export const names = (key: "interfaces" | "zones" | "subnets") =>
  making((c, item) => {
    const those = (c[key] ?? []).filter((x) => x.name !== item.name);
    if (key === "interfaces") return ports(c, those);
    return those.map((x) => ({ value: x.name }));
  }, key);

/** What a policy can name: address objects, the subnets and addresses of IPAM, and the ready-made objects. */
export const addressObjects = making(
  (c, item) =>
    [
      ...c.addresses.map((a) => ({ value: a.name, group: "Address objects", ...((a.type ?? "static") === "static" && a.values?.length === 1 && { note: a.values[0], find: `${a.name} ${a.values[0]}` }) })),
      ...plannedIn(c).map((p) => ({ value: p.name, group: "IPAM", note: p.value, find: `${p.name} ${p.value} ${p.description ?? ""}` })),
      ...knownOptions(c),
    ].filter((o) => o.value !== item.name),
  "addresses", "allocations", "subnets",
);

/** Names of the plan that an interface can take its address from. */
export const planned = making((c) => [...(c.subnets ?? []), ...(c.allocations ?? []).filter((a) => (a.use ?? "device") === "device")].map((x) => ({ value: x.name, label: `${"prefix" in x ? x.prefix : x.address}  ${x.name}`, group: "IPAM" })), "subnets");

/** Whether an address, or what a name of the address plan stands for, is IPv6. */
export const isIpv6 = (v: string, c: Config) => {
  const planned = c.allocations?.find((a) => a.name === v)?.address ?? c.subnets?.find((s) => s.name === v)?.prefix;
  return (planned ?? v).includes(":");
};
const plannedOf = (six: boolean) => Object.assign((c: Config) => planned(c).filter((o) => isIpv6(o.value, c) === six), { makes: planned.makes });

export const tagOptions = making((c) => (c.tags ?? []).map((t) => ({ value: t.name })), "tags");
const markUses: Record<string, string> = { ef: "calls", af41: "real-time video", cs1: "bulk, low priority", cs0: "best effort" };
export const priorities = () =>
  ["ef", "af41", "af42", "af43", "af31", "af32", "af33", "af21", "af22", "af23", "af11", "af12", "af13", "cs7", "cs6", "cs5", "cs4", "cs3", "cs2", "cs1", "cs0"].map((value) => ({ value, label: markUses[value] ? `${value} (${markUses[value]})` : value }));
/** For entries that look only at traffic with a tag. */
export const tagsField: Field = { key: "tags", label: "Match tags", type: "list", only: true, options: tagOptions, help: texts.tags };
/** Shows the tags that an entry asks for, if any. */
export const tagWords = (i: Item) => ((i.tags as string[] | undefined)?.length ? <span className="mt-1 flex items-center gap-1.5 text-xs text-soft">tag <Words of={i.tags} /></span> : null);
export const nameField: Field = { key: "name", label: "Name", placeholder: "Letters, digits, - and _" };
export const descriptionField: Field = { key: "description", label: "Description", help: texts.description };
export const disabledField: Field = { key: "disabled", label: "Disabled", help: texts.disabled, type: "check" };
/** The same in the small forms of a list in an entry. */
export const offField: Field = { key: "disabled", label: "Off", type: "check" };
/** The address of a container or virtual machine, also when it is entered as a name. */
export const addressColumn: Column = {
  head: "Address",
  cell: (i, config) => {
    if (!i.address) return null;
    const ip = ipOf(config, i.address);
    return (
      <>
        <Tag mono>{ip}</Tag>
        {ip !== i.address && i.address !== i.name && <p className="text-xs text-soft">{String(i.address)}</p>}
      </>
    );
  },
};
/** Shows that address in the form too. The firewall finds its name again when it stores the draft, unlike that of a shared configuration. */
export const addressAsIp = { in: (i: Item, config: Config) => (onFirewall && i.address ? { ...i, address: ipOf(config, i.address) } : i), out: (i: Item) => i };
export const nameColumn: Column = {
  head: "Name",
  cell: (i) => (
    <>
      <span className="font-medium">{String(i.name)}</span>
      {i.description ? <p className="text-xs text-soft">{String(i.description)}</p> : null}
    </>
  ),
};
export const text = (key: string, any = "") => (i: Item) => (i[key] ? String(i[key]) : <span className="text-soft">{any}</span>);

/** The interface that is turned off and takes this one along: itself, or what it is built on. */
export function offWith(c: Config, item: Item): string | undefined {
  const seen = new Set<string>();
  for (let i: Item | undefined = item; i && !seen.has(String(i.name)); i = c.interfaces.find((x) => x.name === i?.parent) as Item | undefined) {
    if (i.disabled) return String(i.name);
    seen.add(String(i.name));
  }
  return undefined;
}

const mtuField: Field = { key: "mtu", label: "MTU", help: texts.mtu, type: "number", placeholder: "Automatic" };

const offloadNames: Record<components["schemas"]["HardwareOffload"]["name"], string> = {
  rss: "RSS", checksum: "Checksum", tso: "TSO", gro: "GRO", "udp-gro": "UDP GRO", xdp: "Native XDP", ipsec: "IPsec (ESP)", "flow-offload": "Flow offload", sriov: "SR-IOV",
};

/** What the network card of a port supports, and what is in use. */
function Offloads({ port }: { port: components["schemas"]["HardwarePort"] }) {
  const of = (state: string) => (port.offloads ?? []).filter((o) => o.state === state);
  const row = (title: string, state: string, tone: "good" | "plain") =>
    of(state).length > 0 && (
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="w-28 text-soft">{title}</span>
        {of(state).map((o) => (
          <Tag key={o.name} tone={tone}>{o.name === "rss" && state === "active" ? `RSS, ${port.queues} queues` : offloadNames[o.name]}</Tag>
        ))}
      </div>
    );
  const why = port.offloads?.find((o) => o.name === "xdp" && o.state === "available")?.text;
  return (
    <div className="space-y-2 text-sm">
      {row("In use", "active", "good")}
      {row("Supported", "available", "plain")}
      {of("unavailable").length > 0 && <p className="text-soft"><span className="inline-block w-28">Not supported</span> {of("unavailable").map((o) => offloadNames[o.name]).join(", ")}</p>}
      {why && <p className="text-soft">XDP: {why}</p>}
      <p className="text-soft">
        {[port.mtu && `MTU in force ${port.mtu}${port.mtuMax ? `, maximum ${port.mtuMax}` : ""}`, port.flowControl && `Flow control negotiated: ${port.flowControl}`].filter(Boolean).join(". ")}
      </p>
    </div>
  );
}

export function Interfaces() {
  const live = useInterfaces();
  const cardOf = useCards();
  const { data: machine } = useQuery({ queryKey: ["hardware-problems"], queryFn: () => take(client.GET("/status/hardware")), refetchInterval: 60_000, enabled: onFirewall });
  const portOf = (name: unknown) => machine?.ports.find((p) => p.name === name);
  const offloadOf = (name: unknown, offload: string) => portOf(name)?.offloads?.find((o) => o.name === offload);
  const switches = (useDraft().data?.config.controllers ?? []).filter((x) => !x.disabled && !readOnlyMakers.includes(x.type)).map((x) => x.name);
  const { data: mobile } = useQuery({ queryKey: ["mobile"], queryFn: () => take(client.GET("/status/mobile")), refetchInterval: 5000 });
  const { can, found } = useHardware();
  const { data: neighbors } = useQuery({ queryKey: ["lldp"], queryFn: () => take(client.GET("/status/lldp")), refetchInterval: 10000 });
  const { data: cards = [] } = useWifi();
  const around = useNetworks();
  const wifiConfig = useDraft().data?.config;
  const is = (...t: string[]) => (i: Item) => t.includes(String(i.type));
  const typeNames: Record<string, string> = {
    ethernet: "Port", wifi: "Wi-Fi", vlan: "VLAN", bridge: "Bridge", pppoe: "PPPoE", mobile: "Cellular (4G/5G)", bond: "Bond (link aggregation)",
    gre: "GRE tunnel", ipip: "IPIP tunnel", sit: "IPv6 over IPv4 (6in4)", "6rd": "IPv6 over IPv4 (6rd)", "map-e": "IPv4 over IPv6 (MAP-E)", "map-t": "IPv4 over IPv6 (MAP-T)", dslite: "IPv4 over IPv6 (DS-Lite)", vxlan: "VXLAN tunnel", geneve: "Geneve tunnel", l2tp: "L2TP tunnel",
    wireguard: "WireGuard", ipsec: "IPsec", openvpn: "OpenVPN", tailscale: "Tailscale / Headscale", zerotier: "ZeroTier", cloudflared: "Cloudflare Tunnel", pangolin: "Pangolin", ngrok: "ngrok",
  };
  const tunnels = ["gre", "ipip", "sit", "vxlan", "geneve", "l2tp"];
  const carried = ["6rd", "dslite", "map-e", "map-t"];
  // In a table the tunnel is a property, in the editor its settings are.
  const evpn = (i: Item) => i.type === "vxlan" && Boolean(i["tunnel.evpn"] ?? (i.tunnel as Item | undefined)?.evpn);
  const dialsUp = is("pppoe", "mobile", ...carried);
  const hasIpv6 = (i: Item) => !is("mobile", ...carried)(i) && !isJoined(i);
  // Like Unaddressed in internal/model/ipmode.go, which says what can be shaped.
  const addressed = (i: Item) => !isJoined(i) && (dialsUp(i) || (i.mode ?? "none") !== "none" || !["off", "link-local"].includes(ipv6Mode(i)));
  const socket = (i: Item) => {
    const s = live.data?.find((x) => x.name === i.name);
    return s?.kind && { kind: s.kind, up: s.up };
  };
  const onVpnPage = is("wireguard", "ipsec", "openvpn");
  const inZone = (i: Item) => is(...tunnels)(i) || isJoined(i);
  return (
    <CollectionPage
      name="interfaces"
      noun="interface"
      title="Interfaces"
      empty="No interfaces yet."
      known={(i) => cardOf(i.name)}
      fresh={() => ({ name: "", type: "vlan", mode: "static", ipv6Mode: "link-local" })}
      convert={{
        in: (i, c) => ({ ...i, ...sqmOf(c, String(i.name)), ngrok: i.ngrok && { ...(i.ngrok as Item), endpoints: ((i.ngrok as Item).endpoints as Item[] | undefined)?.map((e) => ({ protocol: "http", ...e })) }, controlServer: (i.tailscale as Item | undefined)?.serverUrl ? "headscale" : "tailscale", zone: c.zones.find((z) => z.interfaces.includes(String(i.name)))?.name ?? "" }),
        out: ({ zone: _, controlServer, ...i }) => ({
          ...withoutSqm(i),
          ...(isMember(i) ? { mode: "none" } : publishes(i) ? { mode: "static" } : {}),
          tailscale: i.type === "tailscale" ? { ...(i.tailscale ?? {}), serverUrl: controlServer === "headscale" ? (i.tailscale as Item | undefined)?.serverUrl || "https://" : undefined } : undefined,
          ...Object.fromEntries(["cloudflared", "pangolin", "ngrok", "zerotier"].map((t) => [t, i.type === t ? (i[t] ?? {}) : undefined])),
          spanningTree: spanningOut(i),
        }),
      }}
      also={(c, i) => {
        if (inZone(i)) moveToZone(c, String(i.name), i.zone);
        saveSqm(c, i);
      }}
      problem={sqmProblem}
      note={(i) =>
        isVpn(i as Config["interfaces"][number]) && (
          <p className="text-sm text-soft">
            Peers, keys and networks: <Link className="text-link" to={pageOfTunnel(wifiConfig, String(i.name))}>{pageOfTunnel(wifiConfig, String(i.name)) === "/vpn" ? "VPN servers" : "VPN clients"}</Link>.
          </p>
        ) || (cardOf(i.name) && <p className="text-sm text-soft">Network card: {cardOf(i.name)}</p>)
      }
      columns={[
        nameColumn,
        {
          head: "Link",
          cell: (i, c) => {
            const by = offWith(c, i);
            if (by) return <Tag>{by === i.name ? "off" : `disabled with ${by}`}</Tag>;
            const m = mobile?.find((x) => x.name === i.name);
            if (m) {
              const bad = Boolean(m.error);
              return (
                <>
                  <Tag tone={m.connected ? "good" : bad ? "bad" : "plain"}>{m.state}</Tag>
                  {m.active && <p className="mt-1 text-xs">active default route</p>}
                  {(m.operator || m.technology) && <p className="mt-1 text-xs text-soft">{[m.operator, m.technology, m.signalPercent === undefined ? "" : `signal ${m.signalPercent}%`].filter(Boolean).join(", ")}</p>}
                  {m.error && <p className="mt-1 max-w-sm text-xs text-bad">{m.error}</p>}
                </>
              );
            }
            const card = i.type === "wifi" && (cards.find((x) => x.name === i.name) ?? cards.find((x) => x.client?.interface === i.name)?.client);
            if (card) return <WifiState card={card} />;
            const s = live.data?.find((x) => x.name === i.name);
            return (
              <>
                {s ? <Tag tone={s.up ? "good" : "plain"}>{s.up ? "up" : "down"}</Tag> : <Tag>not present</Tag>}
                {s?.problem && <p className="mt-1 max-w-sm text-xs text-bad">{s.problem}</p>}
              </>
            );
          },
        },
        {
          head: "Type",
          cell: (i) => (
            <>
              {socket(i) && <span className="mr-2 inline-block align-middle"><PortIcon {...socket(i)!} /></span>}
              {typeNames[String(i.type)]}
              {i.type === "vlan" && ` ${i.vlanId ?? "?"} on ${i.parent ?? "?"}`}
              {i.type === "wifi" && wifiWords(i)}
              {i.type === "pppoe" && ` on ${i.parent ?? "?"}`}
              {is("bridge", "bond")(i) && <Words of={i.members} any="no members" />}
              {evpn(i) ? <> {String((i.tunnel as Item).id ?? "?")}, sites from BGP</> : (tunnels.includes(String(i.type)) || carried.includes(String(i.type))) && <> to <span className="font-mono">{String((i.tunnel as Item | undefined)?.remote ?? "?")}</span></>}
              {cardOf(i.name) && <p className="mt-0.5 text-xs text-soft">{cardOf(i.name)}</p>}
            </>
          ),
        },
        {
          head: "Addresses",
          cell: (i) => {
            const s = live.data?.find((x) => x.name === i.name);
            const fixed = (i.addresses as string[] | undefined) ?? [];
            const got = s?.addresses.filter((a) => !a.startsWith("fe80") && !fixed.includes(a)) ?? [];
            const six = hasIpv6(i) ? ipv6Mode(i) : "off";
            const ways = [
              dialsUp(i) ? "from the ISP" : i.mode === "dhcp" ? "DHCP" : "",
              learnsIpv6(i) ? "SLAAC or DHCPv6" : six === "prefix" ? `IPv6 prefix from ${String(i.prefixFrom ?? "?")}` : "",
            ].filter(Boolean);
            if (!fixed.length && !ways.length) return <span className="text-soft">{six === "link-local" ? "link-local only" : "none"}</span>;
            return (
              <>
                {ways.length > 0 && <span className="text-soft">{ways.join(", ")}</span>}
                <Words of={ways.length ? [...fixed, ...got] : fixed} />
              </>
            );
          },
        },
        { head: "Zone", cell: (i, c) => c.zones.find((z) => z.interfaces.includes(String(i.name)))?.name ?? "" },
      ]}
      fields={[
        {
          key: "type",
          label: "Type", help: texts.type,
          type: "choice",
          // Most providers with PPPoE and IPv6 announce it.
          then: (v) => (v === "bridge" ? { "spanningTree.protocol": "rstp" } : v === "pppoe" ? { mode: "none", ipv6Mode: "auto" } : v === "vlan" && switches.length ? { controllers: switches } : {}),
          options: (_, item) => Object.entries(typeNames).filter(([value]) => value === item.type || (!onVpnPage({ type: value }) && (value !== "wifi" || can("wifi")) && (value !== "mobile" || can("mobile")))).map(([value, label]) => ({ value, label })),
        },
        { ...nameField, options: (_, i) => (i.type === "mobile" || i.type === "wifi" ? found(i.type).map((value) => ({ value, note: cardOf(value) })) : []), help: texts.forAPortACard },
        descriptionField,
        { key: "zone", label: "Zone", options: names("zones"), show: inZone, help: texts.zone },
        ...wifiFields(cards, around, countries, wifiConfig),
        { key: "parent", label: "Parent interface", help: texts.parent, type: "choice", options: names("interfaces"), show: is("vlan", "pppoe") },
        { key: "vlanId", label: "VLAN ID", help: texts.vlanId, type: "number", show: is("vlan") },
        { key: "controllers", label: "Provision on switches", type: "list", only: true, options: (c) => (c.controllers ?? []).filter((x) => !readOnlyMakers.includes(x.type)).map((x) => ({ value: x.name })), show: (i) => is("vlan")(i) && (switches.length > 0 || Boolean((i.controllers as string[] | undefined)?.length)), help: texts.controllers },
        { key: "members", label: "Members", type: "list", only: true, options: names("interfaces"), show: is("bridge", "bond"), help: texts.members },
        ...spanningFields,
        {
          key: "bondMode",
          label: "Bonding mode",
          type: "choice",
          show: is("bond"),
          options: () => [
            { value: "lacp", label: "LACP (802.3ad)" },
            { value: "active-backup", label: "Active-backup" },
          ],
          none: "LACP (802.3ad)",
          help: texts.bondMode,
        },
        { key: "username", label: "Username", show: is("pppoe", "mobile"), help: texts.username },
        { key: "password", label: "Password", help: texts.password, type: "password", show: is("pppoe", "mobile") },
        { key: "mobile.apn", label: "APN", placeholder: "Automatic", show: is("mobile"), help: texts.mobileApn },
        { key: "mobile.pin", label: "SIM PIN", help: texts.mobilePin, type: "password", show: is("mobile") },
        { key: "mobile.onDemand", label: "Failover only", type: "check", show: is("mobile"), help: texts.mobileOnDemand },
        {
          key: "mobile.monitor",
          label: "Failover monitor",
          type: "choice",
          none: "None, on link loss of the primary WAN",
          show: is("mobile"),
          options: making((c, item) => (c.monitors ?? []).filter((m) => m.interface && m.interface !== item.name).map((m) => ({ value: m.name })), "monitors"),
          help: texts.mobileMonitor,
        },
        { key: "mobile.roaming", label: "Allow roaming", type: "check", show: is("mobile"), help: texts.mobileRoaming },
        { key: "tunnel.evpn", label: "EVPN control plane (BGP)", type: "check", show: is("vxlan"), help: texts.tunnelEvpn },
        { key: "tunnel.remote", label: "AFTR address", options: fixedObjects, placeholder: "aftr.example.net", show: is("dslite", "map-e"), help: texts.tunnelRemote },
        { key: "tunnel.remote", label: "Border relay address", help: texts.tunnelRemote2, options: fixedObjects, placeholder: "192.0.2.1", show: is("6rd") },
        { key: "tunnel.remote", label: "Default mapping rule (DMR) prefix", help: texts.tunnelRemote3, placeholder: "2001:db8:ffff::/64", show: is("map-t") },
        { key: "providerRule.ipv6Prefix", label: "Rule IPv6 prefix (BMR)", help: texts.providerRuleIpv6Prefix, placeholder: "2001:db8::/32", show: is("6rd", "map-e", "map-t") },
        { key: "providerRule.ipv4Prefix", label: "Rule IPv4 prefix (BMR)", placeholder: "192.0.2.0/24", show: is("6rd", "map-e", "map-t"), help: texts.providerRuleIpv4Prefix },
        { key: "providerRule.eaLength", label: "EA bits length", help: texts.providerRuleEaLength, type: "number", placeholder: "16", show: is("map-e", "map-t") },
        { key: "providerRule.psidOffset", label: "PSID offset", help: texts.providerRulePsidOffset, type: "number", placeholder: "6", show: is("map-e", "map-t") },
        { key: "providerRule.draftAddress", label: "Draft-3 address format", type: "check", show: is("map-e", "map-t"), help: texts.providerRuleDraftAddress },
        { key: "tunnel.remote", label: "Remote endpoint", options: fixedObjects, placeholder: "203.0.113.9", show: (i) => is(...tunnels)(i) && !evpn(i), help: texts.tunnelRemote4 },
        { key: "tunnel.local", label: "Local endpoint", net: { take: "own" }, options: fixedObjects, show: is("gre", "ipip", "sit", "6rd", "dslite", "vxlan", "l2tp"), help: texts.tunnelLocal },
        { key: "tunnel.farEnds", label: "Allowed remote VTEPs", type: "list", only: true, options: addressObjects, show: evpn, help: texts.tunnelFarEnds },
        { key: "tunnel.routeTarget", label: "Route target", placeholder: "Automatic", show: evpn, help: texts.tunnelRouteTarget },
        { key: "tunnel.id", label: "Tunnel ID (VNI)", type: "number", show: is("gre", "vxlan", "geneve", "l2tp"), help: texts.tunnelId },
        { key: "tunnel.peerId", label: "Peer tunnel ID", help: texts.tunnelPeerId, type: "number", show: is("l2tp"), placeholder: "The same" },
        { key: "tunnel.sessionId", label: "Session ID", help: texts.tunnelSessionId, type: "number", show: is("l2tp"), placeholder: "The tunnel number" },
        { key: "tunnel.peerSessionId", label: "Peer session ID", help: texts.tunnelPeerSessionId, type: "number", show: is("l2tp"), placeholder: "The tunnel number of the far end" },
        { key: "tunnel.port", label: "UDP port", type: "number", show: is("vxlan", "geneve", "l2tp"), placeholder: "Usual", help: texts.tunnelPort },
        { key: "tunnel.ttl", label: "TTL", help: texts.tunnelTtl, type: "number", show: is("gre", "ipip", "sit", "vxlan", "geneve"), placeholder: "64" },
        { key: "addresses", label: "Tunnel source address", type: "list", placeholder: "10.255.77.1/30", help: texts.addresses, show: publishes },
        { key: "cloudflared.token", label: "Token", type: "password", help: texts.cloudflaredToken, show: is("cloudflared") },
        { key: "pangolin.endpoint", label: "Pangolin server URL", placeholder: "https://pangolin.example.com", help: texts.pangolinEndpoint, show: is("pangolin") },
        { key: "pangolin.siteId", label: "Newt ID", help: texts.pangolinSiteId, show: is("pangolin") },
        { key: "pangolin.secret", label: "Newt secret key", type: "password", help: texts.pangolinSecret, show: is("pangolin") },
        { key: "ngrok.authtoken", label: "Authtoken", type: "password", help: texts.ngrokAuthtoken, show: is("ngrok") },
        {
          key: "ngrok.endpoints",
          label: "Endpoints",
          type: "items",
          of: "interfaces.ngrok.endpoints",
          fresh: { protocol: "http" },
          show: is("ngrok"),
          help: texts.ngrokEndpoints,
          fields: [
            { key: "name", label: "Name", help: texts.ngrokName },
            { key: "url", label: "Public URL", placeholder: "Assigned by ngrok", help: texts.ngrokUrl },
            { key: "protocol", label: "Upstream protocol", type: "choice", options: () => [{ value: "http", label: "HTTP" }, { value: "https", label: "HTTPS, verify certificate" }, { value: "https-no-verify", label: "HTTPS, do not verify" }, { value: "tcp", label: "TCP" }, { value: "tls", label: "TLS passthrough" }], help: texts.ngrokProtocol },
            { key: "address", label: "Upstream address", options: fixedObjects, placeholder: "192.168.1.10", help: texts.ngrokAddress },
            { key: "port", label: "Upstream port", type: "number", placeholder: "80", help: texts.ngrokPort },
          ],
        },
        { key: "zerotier.networkId", label: "Network ID", placeholder: "8056c2e21c000001", help: texts.zerotierNetworkId, show: is("zerotier") },
        { key: "zerotier.networks", label: "Accepted managed routes", net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "10.147.17.0/24", help: texts.zerotierNetworks, show: is("zerotier") },
        { key: "controlServer", label: "Coordination server", type: "choice", options: () => [{ value: "tailscale", label: "Tailscale" }, { value: "headscale", label: "Headscale (self-hosted)" }], start: () => "tailscale", help: texts.controlServer, show: is("tailscale") },
        { key: "tailscale.serverUrl", label: "Headscale server URL", placeholder: "https://headscale.example.com", help: texts.tailscaleServerUrl, show: (i) => i.type === "tailscale" && i.controlServer === "headscale" },
        { key: "tailscale.networks", label: "Advertised routes", net: { take: "network" }, type: "list", options: fixedObjects, placeholder: "192.168.1.0/24", help: texts.tailscaleNetworks, show: is("tailscale") },
        { key: "tailscale.acceptRoutes", label: "Accept routes", help: texts.tailscaleAcceptRoutes, type: "check", show: is("tailscale") },
        { key: "tailscale.exitNode", label: "Advertise as exit node", type: "check", help: texts.tailscaleExitNode, show: is("tailscale") },
        { key: "tailscale.authKey", label: "Auth key", type: "password", help: texts.tailscaleAuthKey, show: is("tailscale") },
        {
          key: "mode",
          label: "IPv4 address",
          at: "IPv4",
          type: "choice",
          options: (...[, i]) =>
            i.type === "pppoe"
              ? [{ value: "none", label: "From the ISP" }]
              : [
                  { value: "static", label: "Static" },
                  { value: "dhcp", label: "DHCP" },
                  { value: "none", label: "None" },
                ],
          show: (i) => i.type === "pppoe" || (!dialsUp(i) && !isJoined(i)),
          help: texts.mode,
        },
        { key: "addresses", label: "Static IPv4 addresses", net: { take: "new", only: "ipv4" }, at: "IPv4", type: "list", part: (v, c) => !isIpv6(v, c), placeholder: "192.168.1.1/24", options: plannedOf(false), show: (i) => !dialsUp(i) && !isJoined(i) && (i.mode === "static" || (i.mode === "dhcp" && ((i.addresses as string[] | undefined) ?? []).some((a) => /^[0-9.]+\/32$/.test(a)))), help: texts.addresses2 },
        {
          key: "ipv6Mode",
          label: "IPv6 address",
          at: "IPv6",
          type: "choice",
          start: (i) => ipv6Mode(i),
          // Without named parameters, because a shared configuration also has these choices.
          options: (...[, i]) => Object.entries(ipv6Modes).filter(([m]) => m === i.ipv6Mode || (i.type === "pppoe" ? m !== "prefix" : is("gre", "ipip", "sit")(i) ? ["static", "prefix", "off"].includes(m) : true)).map(([value, label]) => ({ value, label })),
          show: hasIpv6,
          help: texts.ipv6Mode,
        },
        {
          key: "prefixFrom",
          label: "Track interface (prefix delegation)",
          at: "IPv6",
          type: "choice",
          show: (i) => hasIpv6(i) && i.ipv6Mode === "prefix",
          options: (c, item) => ports(c, c.interfaces.filter((x) => (x.requestPrefix || x.type === "6rd") && x.name !== item.name)),
          help: texts.prefixFrom,
        },
        { key: "prefixId", label: "IPv6 subnet ID", help: texts.prefixId, at: "IPv6", type: "number", placeholder: "Automatic", show: (i) => hasIpv6(i) && i.ipv6Mode === "prefix" },
        { key: "addresses", label: "Static IPv6 addresses", at: "IPv6", type: "list", part: isIpv6, placeholder: "2001:db8:1::1/64", options: plannedOf(true), show: (i) => hasIpv6(i) && !["off", "link-local"].includes(String(i.ipv6Mode)) && (i.ipv6Mode === "static" || i.ipv6Mode === "prefix" || ((i.addresses as string[] | undefined) ?? []).some((a) => !/^[0-9.]+\//.test(a))), help: texts.addresses3 },
        { key: "requestPrefix", label: "Prefix delegation size", at: "IPv6", type: "number", placeholder: "Do not ask", show: (i) => hasIpv6(i) && !is("gre", "ipip", "sit")(i) && ["auto", "slaac", "dhcpv6", "static"].includes(String(i.ipv6Mode)), help: texts.requestPrefix },
        { ...mtuField, more: true, show: (i) => !isJoined(i) && i.type !== "ethernet" },
        { ...mtuField, tab: "Hardware", show: is("ethernet") },
        {
          key: "flowControl",
          label: "Flow control (802.3x)",
          help: texts.flowControl,
          type: "choice",
          none: "Driver default",
          tab: "Hardware",
          show: is("ethernet"),
          options: () => [
            { value: "off", label: "Off" },
            { value: "on", label: "Receive and send" },
            { value: "receive", label: "Receive only" },
            { value: "send", label: "Send only" },
          ],
        },
        {
          key: "xdp",
          label: "XDP",
          help: texts.xdp,
          type: "choice",
          tab: "Hardware",
          none: "Native (driver mode), if supported",
          show: (i) => is("ethernet")(i) && (i.xdp === "off" || offloadOf(i.name, "xdp")?.state !== "unavailable"),
          options: () => [{ value: "off", label: "Off" }],
        },
        {
          key: "virtualFunctions",
          label: "Virtual functions (SR-IOV)",
          help: texts.virtualFunctions,
          type: "number",
          tab: "Hardware",
          placeholder: "0",
          show: (i) => is("ethernet")(i) && (i.virtualFunctions != null || !portOf(i.name) || Boolean(portOf(i.name)?.virtualFunctionsMax)),
          below: (i) => {
            const most = portOf(i.name)?.virtualFunctionsMax;
            return most ? <p className="mt-1 text-xs text-soft">Maximum {most}</p> : null;
          },
        },
        {
          key: "offloads",
          label: "Offloads of the network card",
          help: texts.offloads,
          type: "own",
          tab: "Hardware",
          show: (i) => is("ethernet")(i) && Boolean(portOf(i.name)),
          edit: (_, _set, _config, i) => <Offloads port={portOf(i.name)!} />,
        },
        { key: "anySource", label: "Disable reverse path filtering (asymmetric routing)", type: "check", more: true, help: texts.anySource },
        { key: "lldp", label: "LLDP", type: "check", show: is("ethernet"), help: texts.lldp },
        { key: "sqm", label: "Bufferbloat control (SQM)", type: "check", show: addressed, help: sqmTexts.sqm },
        { key: "sqmDownload", label: "SQM download rate (Mbit/s)", type: "number", show: (i) => addressed(i) && !!i.sqm, help: sqmTexts.download },
        { key: "sqmUpload", label: "SQM upload rate (Mbit/s)", type: "number", show: (i) => addressed(i) && !!i.sqm, help: sqmTexts.upload },
        { key: "sqmOverhead", label: "SQM per-packet overhead (bytes)", type: "number", placeholder: "44", show: (i) => addressed(i) && !!i.sqm, help: sqmTexts.overhead },
        disabledField,
      ]}
    >
      <WifiPanels />
      <JoinedPanels />
      <SpanningTree />
      {Boolean(neighbors?.length) && (
        <div className="mt-4">
          <Panel title="LLDP neighbors">
            <Table head={["Interface", "Connected to", "Remote port", "Type", "Address"]} empty="">
              {(neighbors ?? []).map((n, i) => (
                <tr key={i}>
                  <Cell className="font-mono">{n.interface}</Cell>
                  <Cell>
                    {n.system}
                    {n.systemDescription && <p className="max-w-sm text-xs text-soft">{n.systemDescription}</p>}
                  </Cell>
                  <Cell>{n.portDescription || n.port}</Cell>
                  <Cell>{n.kinds?.join(", ")}</Cell>
                  <Cell className="font-mono">{n.address}</Cell>
                </tr>
              ))}
            </Table>
          </Panel>
        </div>
      )}
    </CollectionPage>
  );
}

export const Zones = () => (
  <CollectionPage
    name="zones"
    noun="zone"
    title="Zones"
    about={texts.zones}
    empty="No zones yet."
    fresh={() => ({ name: "", interfaces: [] })}
    columns={[
      nameColumn,
      { head: "Interfaces", cell: (i) => <Words of={i.interfaces} any="none" /> },
      { head: "Management access and local services", cell: (i) => <Words of={i.access} any="nothing" /> },
    ]}
    fields={[
      nameField,
      descriptionField,
      { key: "interfaces", label: "Interfaces", help: texts.interfaces, type: "list", only: true, options: names("interfaces") },
      {
        key: "access",
        label: "Management access and local services",
        type: "list",
        only: true,
        options: choices("https", "ssh", "ping", "dns", "ntp", "central", "api"),
        help: texts.access,
      },
    ]}
  />
);

const countryCodes =
  "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW".split(" ");
const countryNames = new Intl.DisplayNames(["en"], { type: "region" });
const countries = countryCodes.map((value) => ({ value, label: `${countryNames.of(value) ?? value} (${value})` })).sort((a, b) => a.label.localeCompare(b.label));

/** Where an address object keeps what defines it, besides values. */
const definedBy: Record<string, string> = { group: "members", zone: "zones", device: "devices", user: "users", tag: "tags", country: "countries" };

const kind = (type: string, title: string, about: About) => ({ [type]: { title, about, fresh: { type } } });
const objectKinds = {
  ...kind("static", "Hosts and networks", "Static entries"),
  ...kind("group", "Groups", "Object groups"),
  ...kind("dns", "DNS names", "FQDN objects, resolved periodically"),
  ...kind("feed", "External feeds", "Downloaded regularly"),
  ...kind("dynamic", "Dynamic", "Filled by API, policies and monitors, without a commit"),
  ...kind("interface", "Interfaces", "The networks of an interface, also when the provider changes them"),
  ...kind("zone", "Zones", "The networks behind the interfaces of a zone"),
  ...kind("device", "Devices", "By name, or all of a kind, such as Android phones"),
  ...kind("user", "Users", "The devices, sign-ins and VPN connections of people"),
  ...kind("country", "Countries", "Networks used in some countries"),
  ...kind("honeypot", "Honeypot senders", "Who connected to the honeypot lately"),
  ...kind("tag", "Route tags", "The networks of all routes with a tag"),
};

/** Whether something else than a person fills an object, or a member of a group. */
const changesItself = (c: Config, i: Item, seen: string[] = []): boolean =>
  i.type === "group" ? ((i.members as string[] | undefined) ?? []).some((m) => !seen.includes(m) && c.addresses.some((a) => a.name === m && changesItself(c, a, [...seen, m]))) : (i.type ?? "static") !== "static";

const deviceWords = (i: Item) => {
  const what = [((i.kinds as DeviceKind[] | undefined) ?? []).map((k) => kinds[k]?.label ?? k).join(" or "), ((i.systems as (keyof typeof systems)[] | undefined) ?? []).map((s) => systems[s] ?? s).join(" or ")].filter(Boolean);
  return [...((i.devices as string[] | undefined) ?? []), ...(what.length ? [`all: ${what.join(", ")}`] : [])];
};

/** What an object holds now, only to look at. */
function Contents({ of: s, onClose }: { of: components["schemas"]["ObjectStatus"]; onClose: () => void }) {
  return (
    <Dialog title={`Contents of ${s.name}`} onClose={onClose}>
      <dl className="mb-4 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className="text-soft">From</dt>
        <dd className="break-words">{s.origin}</dd>
        {s.live && s.updated && (
          <>
            <dt className="text-soft">Updated</dt>
            <dd>{when(s.updated)}</dd>
          </>
        )}
      </dl>
      {s.live && <Notice tone="info">This object is dynamic. Its contents change by themselves, so they cannot be edited here.</Notice>}
      {s.error && <Notice tone="bad">{s.error}</Notice>}
      <ul aria-label="Addresses" className="mt-3 max-h-80 overflow-y-auto font-mono text-xs leading-6">
        {s.entries.map((e) => (
          <li key={e}>{e}</li>
        ))}
        {s.count > s.entries.length && <li className="font-sans text-soft">and {(s.count - s.entries.length).toLocaleString()} more</li>}
        {s.count === 0 && <li className="font-sans text-soft">No members, so it matches no traffic.</li>}
      </ul>
      {s.hardware && (
        <p className="mt-3 text-xs text-soft">
          Hardware addresses: <span className="font-mono">{s.hardware.join(", ")}</span>
        </p>
      )}
    </Dialog>
  );
}

export function Addresses() {
  const feeds = useFeeds();
  const live = useQuery({ queryKey: ["objects"], queryFn: () => take(client.GET("/objects")), refetchInterval: 10000, enabled: onFirewall });
  useKnownAddresses();
  const is = (...t: string[]) => (i: Item) => t.includes(String(i.type));
  const needs = (i: Item, what: "key" | "username" | "url") => Boolean(feeds.data?.find((f) => f.name === i.catalog)?.needs?.includes(what));
  const [looking, setLooking] = useState("");
  const shown = live.data?.find((x) => x.name === looking);
  return (
    <CollectionPage
      name="addresses"
      noun="address object"
      title="Address objects"
      about={texts.addressObjects}
      empty="No address objects yet."
      others={[
        { key: "ready", title: "Ready-made", about: texts.readyMade, of: (c) => knownAddresses(c) as unknown as Item[] },
        { key: "ipam", title: "IPAM", about: texts.ipamObjects, of: (c) => plannedIn(c).map((p) => ({ ...p, type: "static", values: [p.value] })), path: (i) => [String(i.list), String(i.name)], makes: ["subnets", "allocations"] },
      ]}
      note={(i) => {
        // Nobody types in what these stand for, so show it without an input.
        const now = live.data?.find((x) => x.name === i.name);
        if (!i.name || !now || ["static", "group"].includes(String(i.type ?? "static"))) return null;
        return (
          <details className="mb-3 text-sm">
            <summary className="cursor-pointer text-soft">
              Dynamic source: {now.count.toLocaleString()} {now.count === 1 ? "entry" : "entries"} now{now.updated ? `, updated ${when(now.updated)}` : ""}. The contents cannot be edited here.
            </summary>
            <p className="mt-2 max-h-40 overflow-y-auto font-mono text-xs break-words">{now.entries.slice(0, 200).join(", ") || "Nothing yet"}</p>
          </details>
        );
      }}
      fresh={() => ({ name: "", type: "static" })}
      group={(i) => String(i.type ?? "static")}
      groups={objectKinds}
      columns={[
        nameColumn,
        {
          head: "Definition",
          cell: (i) =>
            i.list ? <span className="flex flex-wrap items-center gap-x-3 gap-y-1"><Words of={i.values} /><span className="text-xs text-soft">{String(i.kind)}</span></span> : i.type === "interface" ? <><Words of={i.interfaces} />{i.hostPart ? <p className="text-xs text-soft">device <span className="font-mono">{String(i.hostPart)}</span></p> : null}</> : i.type === "feed" ? <span className="break-all">{String(i.catalog || i.url || "")}</span> : i.type === "dynamic" ? <span className="text-soft">{live.data?.find((x) => x.name === i.name)?.origin ?? "set by API"}</span> : i.type === "device" ? <Words of={deviceWords(i)} /> : <Words of={i[definedBy[String(i.type)] ?? "values"]} />,
        },
        {
          head: "Members",
          cell: (i, c) => (changesItself(c, i) ? <Tag tone="good">dynamic</Tag> : <Tag>static</Tag>),
        },
        {
          head: "Now", live: true,
          cell: (i) => {
            const s = live.data?.find((x) => x.name === i.name);
            if (!s) return <span className="text-soft">not committed</span>;
            return (
              <span>
                <button type="button" className="text-link hover:underline" aria-label={`Show the contents of ${s.name}`} onClick={() => setLooking(s.name)}>
                  {s.count.toLocaleString()} {s.count === 1 ? "entry" : "entries"}
                </button>
                {s.error && <p className="max-w-xs text-xs text-bad">{s.error}</p>}
              </span>
            );
          },
        },
      ]}
      fields={[
        nameField,
        descriptionField,
        {
          key: "type",
          label: "Type", help: texts.type2,
          type: "choice",
          options: () => [
            { value: "static", label: "Static: hosts, subnets and ranges" },
            { value: "group", label: "Group: nested address objects" },
            { value: "dns", label: "FQDN: resolved host names" },
            { value: "feed", label: "External feed (EDL)" },
            { value: "interface", label: "Interface: its connected subnets" },
            { value: "zone", label: "Zone: subnets of its interfaces" },
            { value: "device", label: "Device: by name or device type" },
            { value: "user", label: "User: IP addresses of signed-in users" },
            { value: "tag", label: "Route tag: tagged prefixes" },
            { value: "country", label: "Country (GeoIP)" },
            { value: "honeypot", label: "Honeypot: senders that connected" },
            { value: "dynamic", label: "Dynamic: set by API" },
          ],
        },
        { key: "values", label: "Addresses", help: texts.values, net: { take: "network" }, type: "list", placeholder: "10.0.0.5, 10.0.0.0/22 or 10.0.0.5-10.0.0.9", show: is("static") },
        { key: "values", label: "Hostnames", help: texts.values2, type: "list", placeholder: "example.com", show: is("dns") },
        { key: "members", label: "Members", help: texts.members2, type: "list", only: true, options: addressObjects, show: is("group") },
        { key: "interfaces", label: "Interfaces", help: texts.interfaces2, type: "list", only: true, options: names("interfaces"), show: is("interface") },
        { key: "zones", label: "Zones", type: "list", only: true, options: names("zones"), show: is("zone"), help: texts.zones2 },
        { key: "devices", label: "Devices", help: texts.devices, type: "list", only: true, options: devices, show: is("device"), any: "No named devices" },
        { key: "kinds", label: "Device types", type: "list", only: true, options: kindOptions, show: is("device"), any: "Any type", help: texts.kinds },
        { key: "systems", label: "Operating systems", type: "list", only: true, options: systemOptions, show: is("device"), any: "Any system", help: texts.systems },
        { key: "users", label: "Users and groups", help: texts.users, type: "list", only: true, options: people, show: is("user") },
        { key: "tags", label: "Tags", type: "list", only: true, options: tagOptions, show: is("tag"), help: texts.tags2 },
        { key: "countries", label: "Countries", type: "list", only: true, options: () => countries, show: is("country"), help: texts.countries },
        { key: "hitHours", label: "Entry lifetime (hours)", help: texts.hitHours, type: "number", placeholder: "24", show: is("honeypot") },
        { key: "hostPart", label: "IPv6 interface ID", placeholder: "::10", show: is("interface"), help: texts.hostPart },
        {
          key: "catalog",
          label: "Predefined feed", help: texts.catalog,
          type: "choice",
          none: "Custom URL",
          options: () => (feeds.data ?? []).filter((f) => f.kind === "addresses").map((f) => ({ value: f.name, label: f.title })),
          show: is("feed"),
        },
        { key: "url", label: "Feed URL", placeholder: "https://", help: texts.url, show: (i) => i.type === "feed" && (!i.catalog || needs(i, "url")) },
        {
          key: "format",
          label: "Format", help: center.format,
          type: "choice",
          none: "List",
          options: () => [{ value: "taxii", label: "TAXII 2.1 (STIX)" }, { value: "misp", label: "MISP" }],
          show: (i) => i.type === "feed" && !i.catalog,
        },
        { key: "username", label: "User name", help: center.username2, show: (i) => i.type === "feed" && (i.catalog ? needs(i, "username") : i.format !== "misp") },
        { key: "key", label: "Key", type: "password", help: center.key, show: (i) => i.type === "feed" && (!i.catalog || needs(i, "key")) },
        { key: "keyHeader", label: "Key header", placeholder: "X-API-Key", help: center.keyHeader, show: (i) => i.type === "feed" && !i.catalog && i.format !== "misp" && !i.username },
        { key: "refreshMinutes", label: "Update interval (minutes)", help: texts.refreshMinutes, type: "number", placeholder: "5 for DNS, 60 for a feed", show: is("dns", "feed") },
      ]}
    >
      <p className="mt-4 text-xs text-soft">
        Countries: <a className="text-link" href="https://db-ip.com" target="_blank" rel="noreferrer">IP Geolocation by DB-IP</a>
      </p>
      {shown && <Contents of={shown} onClose={() => setLooking("")} />}
    </CollectionPage>
  );
}

const nat64: Part = {
  key: "nat64",
  title: "NAT64 and DNS64",
  about: texts.nat64AndDns64,
  fields: [
    { key: "enabled", label: "Translate", help: texts.enabled, type: "check" },
    { key: "zone", label: "External zone (IPv4)", help: texts.zone2, type: "choice", options: names("zones"), show: (i) => Boolean(i.enabled || i.zone) },
    {
      key: "ipv6OnlyNetworks",
      label: "Excluded prefixes",
      type: "list",
      only: true,
      options: names("interfaces"),
      show: (i) => Boolean(i.enabled || i.zone),
      help: texts.ipv6OnlyNetworks,
    },
    { key: "prefix", label: "NAT64 prefix", placeholder: "64:ff9b::/96", show: (i) => Boolean(i.enabled || i.zone), help: texts.prefix },
  ],
};

function Nat64() {
  const { data } = useDraft();
  return data && onFirewall ? <Section part={nat64} config={data.config} look="plain" /> : null;
}

/** The part of the page Policies about networks as a whole. */
export const NetworkTranslation = () => (
  <>
    <CollectionPage
      part
      name="networkTranslations"
      noun="NAT mapping"
      title="1:1 NAT (NETMAP)"
      about={texts.n11NatNetmap}
      empty="No NAT mappings."
      fresh={() => ({ name: "", to: "", inside: "", outside: "" })}
      columns={[
        nameColumn,
        { head: "From", cell: text("from", "any") },
        { head: "To", cell: text("to") },
        { head: "Inside", cell: text("inside") },
        { head: "Translated to", cell: text("outside") },
      ]}
      fields={[
        nameField,
        descriptionField,
        { key: "from", label: "From zone", help: texts.from, type: "choice", options: names("zones"), none: "Any zone" },
        { key: "to", label: "To zone", help: texts.to, type: "choice", options: names("zones") },
        { key: "inside", label: "Internal prefix", help: texts.inside, net: { take: "network" }, options: fixedObjects, placeholder: "fd00:1::/56" },
        { key: "outside", label: "External prefix", options: fixedObjects, placeholder: "2001:db8:1::/56", help: texts.outside },
        disabledField,
      ]}
    />
    <div className="mt-4">
      <Nat64 />
    </div>
  </>
);

/** Interfaces that a static route can lead into without a gateway. */
export const routeTunnels = (c: Config) => ports(c, c.interfaces.filter((i) => ["wireguard", "ipsec", "openvpn", "gre", "ipip", "sit"].includes(i.type ?? "")));

export const Routes = () => (
  <CollectionPage
    name="routes"
    noun="static route"
    keyField="destination"
    title="Static routes"
    about={texts.staticRoutes}
    empty="No static routes. DHCP and PPPoE install the default route."
    fresh={() => ({ destination: "", gateway: "" })}
    columns={[
      { head: "Destination", cell: text("destination") },
      { head: "Gateway", cell: (i) => (i.interface ? `through ${i.interface}` : String(i.gateway)) },
      { head: "Metric", cell: text("metric") },
      { head: "Tag", cell: text("tag") },
    ]}
    fields={[
      { key: "destination", label: "Destination", placeholder: "10.20.0.0/16", options: addressObjects, help: texts.destination },
      { key: "gateway", label: "Gateway", help: texts.gateway, net: {}, options: fixedObjects, placeholder: "192.168.1.2", show: (i) => !i.interface },
      { key: "interface", label: "Or tunnel interface", help: texts.interface, type: "choice", none: "No tunnel", options: routeTunnels },
      { key: "metric", label: "Metric", type: "number", help: texts.metric },
      { key: "tag", label: "Tag", type: "choice", none: "None", options: tagOptions, help: texts.tag },
      { key: "monitor", label: "Gateway monitor", type: "choice", none: "None", options: monitors, help: texts.monitor },
      { key: "backupGateway", label: "Backup gateway", help: texts.backupGateway, net: {}, options: fixedObjects, show: (i) => Boolean(i.monitor || i.backupGateway) },
      disabledField,
    ]}
    top={<RoutingTable />}
  />
);

export function Dhcp() {
  const leases = useQuery({ queryKey: ["leases"], queryFn: () => take(client.GET("/status/leases")), refetchInterval: 10000, enabled: onFirewall });
  const { networks } = useNetworksHere();
  const seenOn = (server: Item) => networks.filter((n) => n.interface && !n.learned && n.interface === server.interface).flatMap((n) => n.uses.filter((u) => u.mac && !u.address.includes(":") && (u.kind === "lease" || u.kind === "seen")));
  return (
    <CollectionPage
      name="dhcp"
      noun="DHCP server"
      keyField="interface"
      title="DHCP"
      empty="No DHCP servers yet."
      fresh={() => ({ interface: "", start: "", end: "" })}
      columns={[
        { head: "Interface", cell: text("interface") },
        { head: "Range", cell: (i) => (i.start ? `${i.start} to ${i.end}` : <span className="text-soft">from IPAM, or only IPv6</span>) },
        { head: "DNS servers", cell: (i) => <Words of={i.dnsServers} any="this firewall" /> },
        { head: "Reservations", cell: (i) => ((i.reservations as unknown[]) ?? []).length || "" },
      ]}
      fields={[
        {
          key: "interface",
          label: "Interface", help: texts.interface2,
          type: "choice",
          options: making((c) => ports(c).map((i) => ({ ...i, label: [i.value, ...networks.filter((n) => n.interface === i.value && !n.range.six && !n.learned).map((n) => n.prefix)].join("  ") })), "interfaces"),
          // A range that is free, or the one of the plan, which needs no typing at all.
          then: (v) => {
            const range = networks.find((n) => n.interface === v && n.dhcp)?.dhcp;
            return range ? (range.planned ? { start: "", end: "" } : { start: range.start, end: range.end }) : {};
          },
        },
        {
          key: "start",
          label: "Pool start", help: texts.start,
          placeholder: "192.168.1.100",
          net: { from: ofInterface, end: "start", only: "ipv4" },
          below: (i) => {
            const range = networks.find((n) => n.interface === i.interface && n.dhcp?.planned)?.dhcp;
            if (!i.start && !i.end) return <p className="mt-1.5 text-xs text-soft">{range ? `Both empty: ${range.start} to ${range.end}, which is ${range.planned} in IPAM` : "Empty: no DHCPv4 pool"}</p>;
            return null;
          },
        },
        { key: "end", label: "Pool end", help: texts.end, placeholder: "192.168.1.249", net: { from: ofInterface, end: "end", only: "ipv4" } },
        {
          key: "ipv6",
          label: "IPv6 addresses",
          type: "choice",
          none: "SLAAC",
          options: () => [
            { value: "assigned", label: "DHCPv6 (stateful)" },
            { value: "both", label: "SLAAC and DHCPv6" },
          ],
          help: texts.ipv6,
        },
        { key: "leaseMinutes", label: "Lease time (minutes)", help: texts.leaseMinutes, type: "number", placeholder: "720" },
        { key: "gateway", label: "Default gateway", options: making((c) => [{ value: "none", label: "none  No default gateway" }, ...fixedObjects(c)], ...fixedObjects.makes!), net: { from: ofInterface, only: "ipv4" }, placeholder: "This firewall", help: texts.dhcpGateway },
        { key: "dnsServers", label: "DNS servers", type: "list", options: orThisFirewall, placeholder: "This firewall", help: texts.dnsServers },
        { key: "ntpServers", label: "NTP servers", type: "list", options: orThisFirewall, net: {}, placeholder: "This firewall, if it is an NTP server here", help: texts.ntpServers },
        { key: "domain", label: "Domain name", placeholder: "From the DNS settings", help: texts.dhcpDomain },
        {
          key: "reservations",
          label: "Reservations",
          type: "items",
          of: "dhcp.reservations",
          dense: true,
          help: texts.reservations,
          fields: [
            { key: "name", label: "Name" },
            {
              key: "mac",
              label: "MAC address",
              options: (_c, _i, server) => seenOn(server).map((u) => ({ value: u.mac!, label: [u.name === u.mac ? "" : u.name, u.address, u.mac].filter(Boolean).join("  "), group: "Devices" })),
              // The device keeps the address it has, until somebody types another one.
              then: (v, i, server) => {
                const u = seenOn(server).find((x) => x.mac === v);
                return u ? { ...(!i.name && u.name !== u.mac && { name: u.name }), ...(!i.address && { address: u.address }) } : {};
              },
            },
            { key: "address", label: "Address", options: fixedObjects, net: { from: ofInterface, free: true, only: "ipv4" } },
            { key: "hostPart", label: "IPv6 interface ID" },
            offField,
            optionsField(false),
          ],
        },
        optionsField(true),
        ...bootFields,
        disabledField,
      ]}
    >
      {onFirewall && <Panel title="Leases" className="mt-4">
        <Table head={["Address", "Name", "MAC address", "Expires"]} empty="No DHCP leases yet.">
          {(leases.data ?? []).map((l) => (
            <tr key={l.address}>
              <Cell>{l.address}</Cell>
              <Cell>{l.hostname}</Cell>
              <Cell>{l.mac || "—"}</Cell>
              <Cell>{when(l.expires)}</Cell>
            </tr>
          ))}
        </Table>
      </Panel>}
      {onFirewall && <BootFiles />}
      <CollectionPage
        part
        name="dhcpRelay"
        noun="DHCP relay"
        keyField="interface"
        title="DHCP relay"
        about={texts.dhcpRelay}
        empty="No DHCP relays."
        fresh={() => ({ interface: "", servers: [] })}
        columns={[
          { head: "Interface", cell: text("interface") },
          { head: "Servers", cell: (i) => <Words of={i.servers} /> },
        ]}
        fields={[
          { key: "interface", label: "Client-facing interface", help: texts.interface3, type: "choice", options: names("interfaces") },
          { key: "servers", label: "DHCP servers", net: {}, type: "list", options: fixedObjects, placeholder: "192.168.1.10", help: texts.servers },
          disabledField,
        ]}
      />
    </CollectionPage>
  );
}
