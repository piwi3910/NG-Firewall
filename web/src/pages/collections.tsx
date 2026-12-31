import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import type { Config } from "../api";
import { client, take, useDraft, useInterfaces } from "../api";
import { CollectionPage, type Column, Words } from "../collection";
import { choices, type Field, type Item } from "../form";
import { making } from "../making";
import type { components } from "../schema";
import { Cell, Dialog, Notice, Panel, Table, Tag, when } from "../ui";
import { appChoices, useApps } from "./apps";
import { type DeviceKind, kindOptions, kinds, systemOptions, systems } from "./found";
import { LiveRoutes } from "./live";
import { type Part, Section } from "./system";
import { devices, dynamicObjects, fixedObjects, ipv6Mode, ipv6Modes, learnsIpv6, monitors, people } from "../objects";
import { live as onFirewall } from "../scope";
import { portOptions, serviceOptions } from "../services";

/** Controllers of which the firewall only reads. */
const readOnlyMakers = ["snmp", "aruba", "ruckus"];

export const names = (key: "interfaces" | "zones" | "addresses" | "subnets") =>
  making((c, item) => (key === "addresses" ? objects(c) : (c[key] ?? [])).filter((x) => x.name !== item.name).map((x) => ({ value: x.name })), key);

/** What a policy can name: address objects, and the subnets and addresses of the plan. */
export const objects = (c: Config): { name: string }[] => [...c.addresses, ...(c.subnets ?? []), ...(c.allocations ?? [])];

/** Names of the plan that an interface can take its address from. */
export const planned = making((c) => [...(c.subnets ?? []), ...(c.allocations ?? []).filter((a) => (a.use ?? "device") === "device")].map((x) => ({ value: x.name })), "subnets");

/** Whether an address, or what a name of the address plan stands for, is IPv6. */
const isIpv6 = (v: string, c: Config) => {
  const planned = c.allocations?.find((a) => a.name === v)?.address ?? c.subnets?.find((s) => s.name === v)?.prefix;
  return (planned ?? v).includes(":");
};
const plannedOf = (six: boolean) => Object.assign((c: Config) => planned(c).filter((o) => isIpv6(o.value, c) === six), { makes: planned.makes });

export const tagOptions = making((c) => (c.tags ?? []).map((t) => ({ value: t.name })), "tags");
export const priorities = choices("ef", "af41", "af42", "af43", "af31", "af32", "af33", "af21", "af22", "af23", "af11", "af12", "af13", "cs7", "cs6", "cs5", "cs4", "cs3", "cs2", "cs1", "cs0");
/** For entries that look only at traffic with a tag. */
export const tagsField: Field = { key: "tags", label: "Only with these tags", type: "list", only: true, options: tagOptions, help: "One of them is enough. Tagging rules and policies set tags. Empty means any traffic" };
/** Shows the tags that an entry asks for, if any. */
export const tagWords = (i: Item) => ((i.tags as string[] | undefined)?.length ? <span className="mt-1 flex items-center gap-1.5 text-xs text-soft">tag <Words of={i.tags} /></span> : null);
export const nameField: Field = { key: "name", label: "Name", placeholder: "Letters, digits, - and _" };
export const descriptionField: Field = { key: "description", label: "Description" };
export const disabledField: Field = { key: "disabled", label: "Turn off without deleting", type: "check" };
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

export function Interfaces() {
  const live = useInterfaces();
  const switches = (useDraft().data?.config.controllers ?? []).filter((x) => !x.disabled && !readOnlyMakers.includes(x.type)).map((x) => x.name);
  const { data: mobile } = useQuery({ queryKey: ["mobile"], queryFn: () => take(client.GET("/status/mobile")), refetchInterval: 5000 });
  const { data: neighbors } = useQuery({ queryKey: ["lldp"], queryFn: () => take(client.GET("/status/lldp")), refetchInterval: 10000 });
  const is = (...t: string[]) => (i: Item) => t.includes(String(i.type));
  const typeNames: Record<string, string> = {
    ethernet: "Port", vlan: "VLAN", bridge: "Bridge", pppoe: "PPPoE", mobile: "Mobile (4G or 5G)", bond: "Joined ports",
    gre: "GRE tunnel", ipip: "IPIP tunnel", sit: "IPv6 over IPv4 (6in4)", "6rd": "IPv6 over IPv4 (6rd)", "map-e": "IPv4 over IPv6 (MAP-E)", "map-t": "IPv4 over IPv6 (MAP-T)", dslite: "IPv4 over IPv6 (DS-Lite)", vxlan: "VXLAN tunnel", geneve: "Geneve tunnel", l2tp: "L2TP tunnel",
    wireguard: "WireGuard", ipsec: "IPsec", tailscale: "Tailscale", cloudflared: "Cloudflare Tunnel",
  };
  const tunnels = ["gre", "ipip", "sit", "vxlan", "geneve", "l2tp"];
  const carried = ["6rd", "dslite", "map-e", "map-t"];
  // In a table the tunnel is a property, in the editor its settings are.
  const evpn = (i: Item) => i.type === "vxlan" && Boolean(i["tunnel.evpn"] ?? (i.tunnel as Item | undefined)?.evpn);
  const dialsUp = is("pppoe", "mobile", ...carried);
  const hasIpv6 = (i: Item) => !is("mobile", ...carried, "tailscale", "cloudflared")(i);
  const onVpnPage = is("wireguard", "ipsec", "tailscale", "cloudflared");
  return (
    <CollectionPage
      name="interfaces"
      noun="interface"
      title="Interfaces"
      about="Physical ports, and the VLANs, bridges, PPPoE connections and tunnels built on them."
      empty="No interfaces yet."
      fresh={() => ({ name: "", type: "vlan", mode: "static", ipv6Mode: "link-local" })}
      columns={[
        nameColumn,
        {
          head: "Link",
          cell: (i) => {
            const m = mobile?.find((x) => x.name === i.name);
            if (m) {
              const bad = Boolean(m.error);
              return (
                <>
                  <Tag tone={m.connected ? "good" : bad ? "bad" : "plain"}>{m.state}</Tag>
                  {m.active && <p className="mt-1 text-xs">carries the internet traffic</p>}
                  {(m.operator || m.technology) && <p className="mt-1 text-xs text-soft">{[m.operator, m.technology, m.signalPercent === undefined ? "" : `signal ${m.signalPercent}%`].filter(Boolean).join(", ")}</p>}
                  {m.error && <p className="mt-1 max-w-sm text-xs text-bad">{m.error}</p>}
                </>
              );
            }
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
              {typeNames[String(i.type)]}
              {i.type === "vlan" && ` ${i.vlanId ?? "?"} on ${i.parent ?? "?"}`}
              {i.type === "pppoe" && ` on ${i.parent ?? "?"}`}
              {is("bridge", "bond")(i) && <Words of={i.members} any="no members" />}
              {evpn(i) ? <> {String((i.tunnel as Item).id ?? "?")}, sites from BGP</> : (tunnels.includes(String(i.type)) || carried.includes(String(i.type))) && <> to <span className="font-mono">{String((i.tunnel as Item | undefined)?.remote ?? "?")}</span></>}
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
              dialsUp(i) ? "from the provider" : i.mode === "dhcp" ? "IPv4 automatic (DHCP)" : "",
              learnsIpv6(i) ? "IPv6 automatic" : six === "prefix" ? `IPv6 network from ${String(i.prefixFrom ?? "?")}` : "",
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
          label: "Type",
          type: "choice",
          // Most providers with PPPoE and IPv6 announce it.
          then: (v) => (v === "pppoe" ? { mode: "none", ipv6Mode: "auto" } : v === "vlan" && switches.length ? { controllers: switches } : {}),
          options: (_, item) => Object.entries(typeNames).filter(([value]) => value === item.type || !onVpnPage({ type: value })).map(([value, label]) => ({ value, label })),
        },
        { ...nameField, help: "For a port, the name Debian reports. Otherwise choose one, up to 15 characters" },
        descriptionField,
        { key: "parent", label: "On interface", type: "choice", options: names("interfaces"), show: is("vlan", "pppoe") },
        { key: "vlanId", label: "VLAN number", type: "number", show: is("vlan") },
        { key: "controllers", label: "Also create it on these switches", type: "list", only: true, options: (c) => (c.controllers ?? []).filter((x) => !readOnlyMakers.includes(x.type)).map((x) => ({ value: x.name })), show: (i) => is("vlan")(i) && (switches.length > 0 || Boolean((i.controllers as string[] | undefined)?.length)), help: "After the commit is confirmed. Deleting the VLAN here leaves it on the switches" },
        { key: "members", label: "Members", type: "list", only: true, options: names("interfaces"), show: is("bridge", "bond"), help: "Members need no address: None for IPv4 and Off for IPv6" },
        {
          key: "bondMode",
          label: "How to use the ports",
          type: "choice",
          show: is("bond"),
          options: () => [
            { value: "lacp", label: "All together (LACP)" },
            { value: "active-backup", label: "One, with the others as backup" },
          ],
          none: "All together (LACP)",
          help: "LACP must also be set up on the switch",
        },
        { key: "username", label: "User name", show: is("pppoe", "mobile"), help: "Mobile connections rarely need one" },
        { key: "password", label: "Password", type: "password", show: is("pppoe", "mobile") },
        { key: "mobile.apn", label: "Access point name (APN)", placeholder: "Automatic", show: is("mobile"), help: "Your mobile provider can tell, such as internet" },
        { key: "mobile.pin", label: "PIN of the SIM card", type: "password", show: is("mobile") },
        { key: "mobile.onDemand", label: "Connect only when the main connection is out", type: "check", show: is("mobile"), help: "Uses no data before. Taking over then takes about half a minute" },
        {
          key: "mobile.monitor",
          label: "Take over when this monitor is down",
          type: "choice",
          none: "Only when the main connection has no link",
          show: is("mobile"),
          options: making((c, item) => (c.monitors ?? []).filter((m) => m.interface && m.interface !== item.name).map((m) => ({ value: m.name })), "monitors"),
          help: "A monitor that tests something on the internet over the main connection also notices trouble at the provider",
        },
        { key: "mobile.roaming", label: "Also connect abroad (roaming)", type: "check", show: is("mobile"), help: "This can be expensive" },
        { key: "tunnel.evpn", label: "Connect many sites, which BGP finds (EVPN)", type: "check", show: is("vxlan"), help: "In a bridge, this stretches the network to all sites. In a VRF, it routes between the sites. Needs a BGP neighbor with EVPN" },
        { key: "tunnel.remote", label: "Far end at the provider", options: fixedObjects, placeholder: "aftr.example.net", show: is("dslite", "map-e"), help: "Name or IPv6 address of the AFTR or border relay. The IPv6 connection must work first" },
        { key: "tunnel.remote", label: "Far end at the provider (border relay)", options: fixedObjects, placeholder: "192.0.2.1", show: is("6rd") },
        { key: "tunnel.remote", label: "Network that stands for IPv4 (default mapping rule)", placeholder: "2001:db8:ffff::/64", show: is("map-t") },
        { key: "providerRule.ipv6Prefix", label: "IPv6 network of the provider's rule", placeholder: "2001:db8::/32", show: is("6rd", "map-e", "map-t") },
        { key: "providerRule.ipv4Prefix", label: "IPv4 network of the provider's rule", placeholder: "192.0.2.0/24", show: is("6rd", "map-e", "map-t"), help: "For 6rd the part that all customers have in common. It can be empty there" },
        { key: "providerRule.eaLength", label: "Length of the embedded address bits", type: "number", placeholder: "16", show: is("map-e", "map-t") },
        { key: "providerRule.psidOffset", label: "Offset of the port numbers", type: "number", placeholder: "6", show: is("map-e", "map-t") },
        { key: "providerRule.draftAddress", label: "Address as in the draft of the standard", type: "check", show: is("map-e", "map-t"), help: "Some providers in Japan need this" },
        { key: "tunnel.remote", label: "Address of the far end", options: fixedObjects, placeholder: "203.0.113.9", show: (i) => is(...tunnels)(i) && !evpn(i), help: "Tunnels do not encrypt. Use a VPN across the internet" },
        { key: "tunnel.local", label: "Address of this firewall", options: fixedObjects, show: is("gre", "ipip", "sit", "6rd", "dslite", "vxlan", "l2tp"), help: "Empty uses the one that leads to the far end. Needed for L2TP and EVPN, and for GRE and IPIP over IPv6" },
        { key: "tunnel.farEnds", label: "Far ends that may send", type: "list", only: true, options: names("addresses"), show: evpn, help: "Empty means the BGP neighbors with EVPN. Tunnels do not encrypt. Use a VPN across the internet" },
        { key: "tunnel.routeTarget", label: "Route target", placeholder: "Automatic", show: evpn, help: "Only when other routers use a fixed one, such as 65001:100" },
        { key: "tunnel.id", label: "Tunnel number", type: "number", show: is("gre", "vxlan", "geneve", "l2tp"), help: "The same on both ends. Called key for GRE and VNI for VXLAN and Geneve. GRE works without" },
        { key: "tunnel.peerId", label: "Tunnel number of the far end", type: "number", show: is("l2tp"), placeholder: "The same" },
        { key: "tunnel.sessionId", label: "Session number", type: "number", show: is("l2tp"), placeholder: "The tunnel number" },
        { key: "tunnel.peerSessionId", label: "Session number of the far end", type: "number", show: is("l2tp"), placeholder: "The tunnel number of the far end" },
        { key: "tunnel.port", label: "UDP port", type: "number", show: is("vxlan", "geneve", "l2tp"), placeholder: "Usual", help: "L2TP uses no UDP unless a port is set" },
        { key: "tunnel.ttl", label: "Hops allowed on the way", type: "number", show: is("gre", "ipip", "sit", "vxlan", "geneve"), placeholder: "64" },
        {
          key: "mode",
          label: "IPv4 address",
          at: "IPv4",
          type: "choice",
          options: (...[, i]) =>
            i.type === "pppoe"
              ? [{ value: "none", label: "From the provider" }]
              : [
                  { value: "static", label: "Fixed" },
                  { value: "dhcp", label: "Automatic (DHCP)" },
                  { value: "none", label: "None" },
                ],
          show: (i) => i.type === "pppoe" || !dialsUp(i),
          help: "Members of a bridge or of joined ports need None",
        },
        { key: "addresses", label: "Fixed IPv4 addresses", at: "IPv4", type: "list", part: (v, c) => !isIpv6(v, c), placeholder: "192.168.1.1/24", options: plannedOf(false), show: (i) => !dialsUp(i) && i.mode === "static", help: "Or the name of a subnet or address of the address plan" },
        {
          key: "ipv6Mode",
          label: "IPv6 address",
          at: "IPv6",
          type: "choice",
          start: (i) => ipv6Mode(i),
          // Without named parameters, because a shared configuration also has these choices.
          options: (...[, i]) => Object.entries(ipv6Modes).filter(([m]) => m === i.ipv6Mode || (i.type === "pppoe" ? m !== "prefix" : is("gre", "ipip", "sit")(i) ? ["static", "prefix", "off"].includes(m) : true)).map(([value, label]) => ({ value, label })),
          show: hasIpv6,
          help: "Members of a bridge or of joined ports need Off",
        },
        {
          key: "prefixFrom",
          label: "IPv6 network from",
          at: "IPv6",
          type: "choice",
          show: (i) => hasIpv6(i) && i.ipv6Mode === "prefix",
          options: (c, item) => c.interfaces.filter((x) => (x.requestPrefix || x.type === "6rd") && x.name !== item.name).map((x) => ({ value: x.name })),
          help: "Internet connection that asks for a prefix. Devices here use a part of it",
        },
        { key: "prefixId", label: "IPv6 network number", at: "IPv6", type: "number", placeholder: "Automatic", show: (i) => hasIpv6(i) && i.ipv6Mode === "prefix" },
        { key: "addresses", label: "Fixed IPv6 addresses", at: "IPv6", type: "list", part: isIpv6, placeholder: "2001:db8:1::1/64", options: plannedOf(true), show: (i) => hasIpv6(i) && !["off", "link-local"].includes(String(i.ipv6Mode)) && (i.ipv6Mode === "static" || i.ipv6Mode === "prefix" || ((i.addresses as string[] | undefined) ?? []).some((a) => !/^[0-9.]+\//.test(a))), help: "Or the name of a subnet or address of the address plan" },
        { key: "requestPrefix", label: "Ask the provider for an IPv6 prefix of length", at: "IPv6", type: "number", placeholder: "Do not ask", show: (i) => hasIpv6(i) && !is("gre", "ipip", "sit")(i) && ["auto", "slaac", "dhcpv6", "static"].includes(String(i.ipv6Mode)), help: "For an internet connection. Often 56 or 48. Your provider can tell. Inside interfaces can then take their IPv6 network from it" },
        { key: "mtu", label: "MTU", type: "number", placeholder: "Automatic" },
        { key: "anySource", label: "Accept senders that belong to another interface", type: "check", help: "Otherwise they count as forged. Only for networks where answers take another way" },
        { key: "lldp", label: "Show what is connected here (LLDP)", type: "check", show: is("ethernet"), help: "Switches and access points tell their name and port, and learn the name of this firewall. Better off towards the internet" },
      ]}
    >
      {Boolean(neighbors?.length) && (
        <div className="mt-6">
          <Panel title="Connected equipment">
            <Table head={["Interface", "Connected to", "Its port", "Kind", "Address"]} empty="">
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
    about="Interfaces with the same level of trust. Traffic between zones is denied unless a policy allows it."
    empty="No zones yet."
    fresh={() => ({ name: "", interfaces: [] })}
    columns={[
      nameColumn,
      { head: "Interfaces", cell: (i) => <Words of={i.interfaces} any="none" /> },
      { head: "May use on the firewall", cell: (i) => <Words of={i.access} any="nothing" /> },
    ]}
    fields={[
      nameField,
      descriptionField,
      { key: "interfaces", label: "Interfaces", type: "list", only: true, options: names("interfaces") },
      {
        key: "access",
        label: "May use on the firewall",
        type: "list",
        only: true,
        options: choices("https", "ssh", "ping", "dns", "ntp", "central"),
        help: "https is this web interface. DHCP works wherever a DHCP server is set up",
      },
    ]}
  />
);

export function Policies() {
  const apps = useApps();
  const hits = useQuery({ queryKey: ["policies"], queryFn: () => take(client.GET("/status/policies")), refetchInterval: 5000, enabled: onFirewall });
  const tone = { allow: "good", deny: "bad", reject: "bad" } as const;
  return (
    <CollectionPage
      name="policies"
      noun="policy"
      title="Policies"
      about="Traffic goes from one zone to another, so only the policies of that pair count. They are checked from top to bottom, and the first match decides. Traffic that matches none is denied."
      ordered
      group={(i) => `${String(i.from) || "?"} → ${i.to === "firewall" ? "this firewall" : String(i.to) || "?"}`}
      empty="No policies yet. All traffic between zones is denied."
      fresh={() => ({ name: "", from: "", to: "", action: "allow" })}
      columns={[
        nameColumn,
        { head: "Source", cell: (i) => <><Words of={i.sources} any="any" />{tagWords(i)}</> },
        { head: "User", cell: (i) => <Words of={i.users} any="any" /> },
        { head: "Destination", cell: (i) => <Words of={i.destinations} any="any" /> },
        { head: "Service", cell: (i) => <Words of={i.services} any="any" /> },
        { head: "App", cell: (i) => <Words of={i.apps} any="any" /> },
        {
          head: "Action",
          cell: (i, c) => (
            <span className="flex flex-wrap gap-1">
              <Tag tone={tone[i.action as keyof typeof tone]}>{String(i.action)}</Tag>
              {i.ips ? <Tag tone={c.ips?.enabled ? "good" : "warn"}>{c.ips?.enabled ? `ips ${i.ips}` : "ips off"}</Tag> : null}
              {i.antivirus ? <Tag tone={c.antivirus?.enabled ? "good" : "warn"}>{c.antivirus?.enabled ? `malware ${i.antivirus}` : "malware scan off"}</Tag> : null}
              {i.tls ? <Tag tone={c.decryption?.enabled && (i.tls === "check" || c.ips?.enabled || (i.antivirus && c.antivirus?.enabled)) ? "good" : "warn"}>{c.decryption?.enabled ? `ssl ${i.tls}` : "ssl inspection off"}</Tag> : null}
              {i.setTag ? <Tag>tag {String(i.setTag)}</Tag> : null}
              {i.log ? <Tag>log</Tag> : null}
            </span>
          ),
        },
        { head: "Matches", live: true, cell: (i) => <span className="tabular-nums">{hits.data?.find((h) => h.name === i.name)?.matches.toLocaleString() ?? ""}</span> },
      ]}
      fields={[
        nameField,
        descriptionField,
        {
          key: "action",
          label: "Action",
          type: "choice",
          options: () => [
            { value: "allow", label: "Allow" },
            { value: "deny", label: "Deny, without an answer" },
            { value: "reject", label: "Reject, and tell the sender" },
          ],
        },
        { key: "from", label: "From zone", at: "From", type: "choice", options: names("zones") },
        {
          key: "to",
          label: "To zone",
          at: "To",
          type: "choice",
          options: making((c, i) => [...names("zones")(c, i), { value: "firewall", label: "This firewall itself" }], "zones"),
        },
        { key: "sources", label: "Sources", at: "From", type: "list", only: true, options: names("addresses"), any: "Any address" },
        {
          key: "users",
          label: "Users and groups",
          at: "From",
          any: "Anyone",
          type: "list",
          only: true,
          options: people,
          help: "Traffic from their devices, sign-ins and VPN connections. An unknown device never matches",
        },
        { key: "destinations", label: "Destinations", at: "To", type: "list", only: true, options: names("addresses"), any: "Any address" },
        { key: "services", label: "Services", at: "What", type: "list", only: true, options: serviceOptions, any: "Any service" },
        {
          key: "apps",
          label: "Apps",
          at: "What",
          any: "Any app",
          type: "list",
          only: true,
          options: making((c) => appChoices(apps.data, c), "apps"),
          show: (i) => i.to !== "firewall",
          help: "On any port. The app shows in the first data of a connection, which waits until the policies have decided",
        },
        { ...tagsField, more: true },
        {
          key: "ips",
          label: "Attacks in this traffic",
          type: "choice",
          none: "Do not look for them",
          options: () => [
            { value: "detect", label: "Detect: only raise an alert" },
            { value: "block", label: "Block: also stop the connection" },
          ],
          show: (i) => i.action === "allow" && i.to !== "firewall",
          help: "Needs intrusion prevention to be on. Inspected traffic is slower than the fast path",
        },
        {
          key: "antivirus",
          label: "Malware in downloads",
          type: "choice",
          none: "Do not look for it",
          options: () => [
            { value: "detect", label: "Detect: only write it to the log" },
            { value: "block", label: "Stop: the file does not arrive" },
          ],
          show: (i) => i.action === "allow" && i.to !== "firewall",
          help: "Needs malware scanning to be on. Encrypted downloads are only scanned where the policy also opens connections",
        },
        {
          key: "tls",
          label: "Encrypted connections (SSL, TLS)",
          type: "choice",
          none: "Leave them closed",
          options: () => [
            { value: "check", label: "Only check the certificates of servers" },
            { value: "open", label: "Open them: devices need our certificate" },
            { value: "own-servers", label: "Open them to our own servers" },
          ],
          show: (i) => i.action === "allow" && i.to !== "firewall",
          help: "Needs SSL inspection to be on, where each choice is explained. To open them, also look for attacks or malware",
        },
        {
          key: "addSourceTo",
          label: "Remember the source in",
          more: true,
          type: "choice",
          none: "Do not remember",
          options: dynamicObjects,
          help: "Adds the sender to a dynamic object, for example to block port scanners for a day with another policy",
        },
        { key: "addSourceMinutes", label: "Remember for how many minutes", type: "number", placeholder: "60", more: true, show: (i) => Boolean(i.addSourceTo) },
        { key: "setTag", label: "Set the tag", more: true, type: "choice", none: "Leave it unchanged", options: tagOptions, show: (i) => i.action === "allow", help: "For source NAT, speed limits and the priority of packets. The way out is chosen before policies, so policy routes need a tagging rule" },
        { key: "log", label: "Log new connections", type: "check" },
        disabledField,
      ]}
    />
  );
}

const countryCodes =
  "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW".split(" ");
const countryNames = new Intl.DisplayNames(["en"], { type: "region" });
const countries = countryCodes.map((value) => ({ value, label: `${countryNames.of(value) ?? value} (${value})` })).sort((a, b) => a.label.localeCompare(b.label));

/** Where an address object keeps what defines it, besides values. */
const definedBy: Record<string, string> = { group: "members", zone: "zones", device: "devices", user: "users", tag: "tags", country: "countries" };

const kind = (type: string, title: string, about: string) => ({ [type]: { title, about, fresh: { type } } });
const objectKinds = {
  ...kind("static", "Hosts and networks", "Addresses, networks and ranges that you type"),
  ...kind("group", "Groups", "Other objects together under one name"),
  ...kind("dns", "DNS names", "The addresses of host names, looked up again and again"),
  ...kind("feed", "Lists from the web", "Downloaded regularly, ready-made or your own"),
  ...kind("dynamic", "Dynamic", "Filled by programs, policies and monitors, without a commit"),
  ...kind("interface", "Interfaces", "The networks of an interface, also when the provider changes them"),
  ...kind("zone", "Zones", "The networks behind the interfaces of a zone"),
  ...kind("device", "Devices", "By name, or all of a kind, such as Android phones"),
  ...kind("user", "Users", "The devices, sign-ins and VPN connections of people"),
  ...kind("country", "Countries", "Networks used in some countries"),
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
        {s.count === 0 && <li className="font-sans text-soft">Nothing now, so it matches no traffic by address.</li>}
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
  const feeds = useQuery({ queryKey: ["threat-feeds"], queryFn: () => take(client.GET("/threat-feeds")), staleTime: Number.POSITIVE_INFINITY });
  const live = useQuery({ queryKey: ["objects"], queryFn: () => take(client.GET("/objects")), refetchInterval: 10000, enabled: onFirewall });
  const is = (...t: string[]) => (i: Item) => t.includes(String(i.type));
  const [looking, setLooking] = useState("");
  const shown = live.data?.find((x) => x.name === looking);
  return (
    <CollectionPage
      name="addresses"
      noun="address object"
      title="Address objects"
      about="Named addresses for policies, NAT and routes. You type the contents of static objects. The firewall fills dynamic ones, and you only say what they follow."
      empty="No address objects yet."
      fresh={() => ({ name: "", type: "static" })}
      group={(i) => String(i.type ?? "static")}
      groups={objectKinds}
      columns={[
        nameColumn,
        {
          head: "Definition",
          cell: (i) =>
            i.type === "interface" ? <><Words of={i.interfaces} />{i.hostPart ? <p className="text-xs text-soft">device <span className="font-mono">{String(i.hostPart)}</span></p> : null}</> : i.type === "feed" ? <span className="break-all">{String(i.catalog || i.url || "")}</span> : i.type === "dynamic" ? <span className="text-soft">{live.data?.find((x) => x.name === i.name)?.origin ?? "filled through the API"}</span> : i.type === "device" ? <Words of={deviceWords(i)} /> : <Words of={i[definedBy[String(i.type)] ?? "values"]} />,
        },
        {
          head: "Contents",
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
          label: "Type",
          type: "choice",
          options: () => [
            { value: "static", label: "Static: hosts, networks and ranges" },
            { value: "group", label: "Group: other objects together" },
            { value: "dns", label: "DNS: follows host names" },
            { value: "feed", label: "Feed: a list from the web" },
            { value: "interface", label: "Interface: its networks, also when the provider changes them" },
            { value: "zone", label: "Zone: the networks behind its interfaces" },
            { value: "device", label: "Device: by name or by kind" },
            { value: "user", label: "User: the devices, sign-ins and VPN connections of people" },
            { value: "tag", label: "Tag: the networks of routes with it" },
            { value: "country", label: "Country: networks used there" },
            { value: "dynamic", label: "Dynamic: filled through the API" },
          ],
        },
        { key: "values", label: "Addresses", type: "list", placeholder: "10.0.0.5, 10.0.0.0/22 or 10.0.0.5-10.0.0.9", show: is("static") },
        { key: "values", label: "Host names", type: "list", placeholder: "example.com", show: is("dns") },
        { key: "members", label: "Members", type: "list", only: true, options: names("addresses"), show: is("group") },
        { key: "interfaces", label: "Interfaces", type: "list", only: true, options: names("interfaces"), show: is("interface") },
        { key: "zones", label: "Zones", type: "list", only: true, options: names("zones"), show: is("zone"), help: "A zone with the way to the internet stands for its own networks, not for the internet" },
        { key: "devices", label: "Devices", type: "list", only: true, options: devices, show: is("device"), any: "None by name" },
        { key: "kinds", label: "And all devices of these kinds", type: "list", only: true, options: kindOptions, show: is("device"), any: "Any kind", help: "As the firewall recognises them, also those that join later" },
        { key: "systems", label: "With one of these operating systems", type: "list", only: true, options: systemOptions, show: is("device"), any: "Any system", help: "Phones and Android together mean all Android phones. A device can fake what it is, so block with this, and allow by name" },
        { key: "users", label: "Users and groups", type: "list", only: true, options: people, show: is("user") },
        { key: "tags", label: "Tags", type: "list", only: true, options: tagOptions, show: is("tag"), help: "Static routes and routes from other routers" },
        { key: "countries", label: "Countries", type: "list", only: true, options: () => countries, show: is("country"), help: "Where an address is used, which a VPN or a mobile network can hide. Updated every month" },
        { key: "hostPart", label: "Only the device with an IPv6 address that ends with", placeholder: "::10", show: is("interface"), help: "Empty means the whole IPv4 and IPv6 networks" },
        {
          key: "catalog",
          label: "Ready-made list",
          type: "choice",
          none: "None, use the address below",
          options: () => (feeds.data ?? []).map((f) => ({ value: f.name, label: f.title })),
          show: is("feed"),
        },
        { key: "url", label: "Address of the list", placeholder: "https://", help: "One host, network or range per line", show: (i) => i.type === "feed" && !i.catalog },
        { key: "refreshMinutes", label: "Update every (minutes)", type: "number", placeholder: "5 for DNS, 60 for a feed", show: is("dns", "feed") },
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
  title: "IPv4 internet for devices with only IPv6",
  about: "Translates IPv6 into IPv4 (NAT64), so a network can do without IPv4 addresses. Policies treat this traffic as if it went straight to the zone.",
  fields: [
    { key: "enabled", label: "Translate", type: "check" },
    { key: "zone", label: "Zone of the IPv4 internet connection", type: "choice", options: names("zones"), show: (i) => Boolean(i.enabled || i.zone) },
    {
      key: "ipv6OnlyNetworks",
      label: "Networks that need no IPv4",
      type: "list",
      only: true,
      options: names("interfaces"),
      show: (i) => Boolean(i.enabled || i.zone),
      help: "Devices here get an IPv6 address for every name (DNS64). Phones and computers that support it stop using IPv4. The others keep it",
    },
    { key: "prefix", label: "Network that stands for IPv4", placeholder: "64:ff9b::/96", show: (i) => Boolean(i.enabled || i.zone), help: "Only change this if the usual one is in use already" },
  ],
};

function Nat64() {
  const { data } = useDraft();
  return data && onFirewall ? <Section part={nat64} config={data.config} look="plain" /> : null;
}

export const Nat = () => (
  <div className="space-y-10">
    <div>
      <CollectionPage
        name="destinationNat"
        noun="port forward"
        title="Port forwarding"
        about="Destination NAT: sends traffic for the firewall to a device inside. A policy must also allow it to the inside address. A device with a public IPv6 address needs only the policy."
        ordered
        empty="No port forwards yet."
        fresh={() => ({ name: "", from: "", protocol: "tcp", port: "", target: "" })}
        columns={[
          nameColumn,
          { head: "From", cell: (i) => <>{text("from")(i)}{(i.sources as string[] | undefined)?.length ? <Words of={i.sources} /> : null}{tagWords(i)}</> },
          { head: "Arrives at", cell: (i) => `${i.address ?? "firewall"}, ${i.protocol} ${i.port}` },
          { head: "Goes to", cell: (i) => `${i.target}${i.targetPort ? `, port ${i.targetPort}` : ""}` },
        ]}
        fields={[
          nameField,
          descriptionField,
          { key: "from", label: "From zone", type: "choice", options: names("zones") },
          { key: "sources", label: "Only from", type: "list", only: true, options: names("addresses"), help: "Such as the countries that may connect. Empty means any address" },
          { key: "address", label: "Arrives at address", options: fixedObjects, placeholder: "Any address of the firewall" },
          { key: "protocol", label: "Protocol", type: "choice", options: choices("tcp", "udp") },
          { key: "port", label: "Port", placeholder: "443 or 8000-8100", options: portOptions, help: "Or the name of a service with ports" },
          { key: "target", label: "Inside address", options: fixedObjects, placeholder: "192.168.1.10", help: "IPv4 or IPv6. Traffic must arrive with the same kind" },
          { key: "targetPort", label: "Inside port", placeholder: "The same port" },
          tagsField,
          disabledField,
        ]}
      />
    </div>
    <div>
      <CollectionPage
        name="sourceNat"
        noun="rule"
        title="Source NAT"
        about="Source NAT, or masquerading: lets inside devices share the address of the firewall. A rule is only about IPv4, unless you turn on IPv6 in it."
        ordered
        empty="No rules yet. Devices keep their own address when they leave."
        fresh={() => ({ name: "", to: "" })}
        columns={[
          nameColumn,
          { head: "From", cell: text("from", "any") },
          { head: "To", cell: text("to") },
          { head: "Sources", cell: (i) => <><Words of={i.sources} any="any" />{tagWords(i)}</> },
          { head: "Destinations", cell: (i) => <><Words of={i.destinations} any="any" />{(i.services as string[] | undefined)?.length ? <Words of={i.services} /> : null}</> },
          { head: "New address", cell: (i) => (i.keep ? "unchanged" : i.insidePrefix ? <span className="font-mono">{`${i.insidePrefix} becomes ${i.outsidePrefix ?? "?"}`}</span> : <>{text("address", "outgoing interface")(i)}{i.ipv6 ? " (IPv4 and IPv6)" : ""}</>) },
        ]}
        fields={[
          nameField,
          descriptionField,
          { key: "from", label: "From zone", type: "choice", options: names("zones"), none: "Any zone" },
          { key: "to", label: "To zone", type: "choice", options: names("zones") },
          { key: "sources", label: "Sources", type: "list", only: true, options: names("addresses"), help: "Empty means any address", show: (i) => !i.insidePrefix },
          { key: "destinations", label: "Destinations", type: "list", only: true, options: names("addresses"), help: "Empty means any address", show: (i) => !i.insidePrefix },
          { key: "services", label: "Services", type: "list", only: true, options: serviceOptions, help: "Empty means any service", show: (i) => !i.insidePrefix },
          { ...tagsField, show: (i) => !i.insidePrefix },
          { key: "keep", label: "Leave the sender as it is, as an exception to the rules below", type: "check", show: (i) => !i.insidePrefix && !i.address && !i.ipv6 },
          { key: "address", label: "New address", options: fixedObjects, placeholder: "Address of the outgoing interface", show: (i) => !i.insidePrefix && !i.keep },
          { key: "ipv6", label: "Also for IPv6", type: "check", show: (i) => !i.insidePrefix && !i.address && !i.keep, help: "Only for a connection that gives no IPv6 prefix for your networks, such as a backup line" },
          { key: "insidePrefix", label: "Or translate a whole network", options: fixedObjects, placeholder: "fd00:1::/56", show: (i) => !i.keep, help: "Every device keeps an address of its own" },
          { key: "outsidePrefix", label: "Into this network", options: fixedObjects, placeholder: "2001:db8:1::/56", show: (i) => Boolean(i.insidePrefix), help: "Of the same size" },
          disabledField,
        ]}
      />
    </div>
    <Nat64 />
  </div>
);

/** Interfaces that a static route can lead into without a gateway. */
export const routeTunnels = (c: Config) => c.interfaces.filter((i) => ["wireguard", "ipsec", "gre", "ipip", "sit"].includes(i.type ?? "")).map((i) => ({ value: i.name }));

export const Routes = () => (
  <CollectionPage
    name="routes"
    noun="route"
    keyField="destination"
    title="Static routes"
    about="Networks behind other routers. Networks of the firewall itself need no route."
    empty="No static routes. DHCP and PPPoE set the way to the internet by themselves."
    fresh={() => ({ destination: "", gateway: "" })}
    columns={[
      { head: "Destination", cell: text("destination") },
      { head: "Gateway", cell: (i) => (i.interface ? `through ${i.interface}` : String(i.gateway)) },
      { head: "Metric", cell: text("metric") },
      { head: "Tag", cell: text("tag") },
    ]}
    fields={[
      { key: "destination", label: "Destination", placeholder: "10.20.0.0/16", options: names("addresses"), help: "A network or an address object. 0.0.0.0/0 is the way to the IPv4 internet, and ::/0 to the IPv6 internet" },
      { key: "gateway", label: "Gateway", options: fixedObjects, placeholder: "192.168.1.2", show: (i) => !i.interface },
      { key: "interface", label: "Or into a tunnel", type: "choice", none: "No tunnel", options: routeTunnels },
      { key: "metric", label: "Metric", type: "number", help: "The lower number wins when routes compete" },
      { key: "tag", label: "Tag", type: "choice", none: "None", options: tagOptions, help: "Routing protocols and address objects can ask for it" },
      { key: "monitor", label: "Monitor of the gateway", type: "choice", none: "None", options: monitors, help: "Traffic uses the backup gateway while this monitor is down" },
      { key: "backupGateway", label: "Backup gateway", options: fixedObjects, show: (i) => Boolean(i.monitor || i.backupGateway) },
    ]}
  >
    <LiveRoutes />
  </CollectionPage>
);

export function Dhcp() {
  const leases = useQuery({ queryKey: ["leases"], queryFn: () => take(client.GET("/status/leases")), refetchInterval: 10000, enabled: onFirewall });
  return (
    <CollectionPage
      name="dhcp"
      noun="server"
      keyField="interface"
      title="DHCP"
      about="Gives devices an address, the gateway and a DNS server. Interfaces with a part of the provider's IPv6 prefix announce it by themselves."
      empty="No DHCP servers yet."
      fresh={() => ({ interface: "", start: "", end: "" })}
      columns={[
        { head: "Interface", cell: text("interface") },
        { head: "Range", cell: (i) => (i.start ? `${i.start} to ${i.end}` : <span className="text-soft">from the address plan, or only IPv6</span>) },
        { head: "DNS servers", cell: (i) => <Words of={i.dnsServers} any="this firewall" /> },
        { head: "Reservations", cell: (i) => ((i.reservations as unknown[]) ?? []).length || "" },
      ]}
      fields={[
        { key: "interface", label: "Interface", type: "choice", options: names("interfaces") },
        { key: "start", label: "First address", placeholder: "192.168.1.100", help: "Leave both empty to use the DHCP range of the address plan" },
        { key: "end", label: "Last address", placeholder: "192.168.1.249" },
        {
          key: "ipv6",
          label: "IPv6 addresses",
          type: "choice",
          none: "Devices choose their own",
          options: () => [
            { value: "assigned", label: "Assigned by this server (DHCPv6)" },
            { value: "both", label: "Both" },
          ],
          help: "Android devices cannot use assigned addresses, so choose Both if there are any",
        },
        { key: "leaseMinutes", label: "Lease time (minutes)", type: "number", placeholder: "720" },
        { key: "dnsServers", label: "DNS servers", type: "list", options: fixedObjects, help: "Empty means this firewall" },
        {
          key: "reservations",
          label: "Reservations",
          type: "items",
          help: "Devices that always get the same address",
          fields: [
            { key: "name", label: "Name" },
            { key: "mac", label: "Hardware address" },
            { key: "address", label: "Address", options: fixedObjects },
            { key: "hostPart", label: "End of IPv6 address" },
          ],
        },
        {
          key: "options",
          label: "More options",
          type: "items",
          help: "By option number, such as 66 for a TFTP server or 42 for time servers. Separate addresses with commas",
          fields: [
            { key: "code", label: "Number" },
            { key: "value", label: "Value" },
            { key: "always", label: "Send unasked", type: "check" },
          ],
        },
      ]}
    >
      {onFirewall && <Panel title="Leases" className="mt-6">
        <Table head={["Address", "Name", "Hardware address", "Expires"]} empty="No device has an address from this firewall yet.">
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
      <CollectionPage
        part
        name="dhcpRelay"
        noun="relay"
        keyField="interface"
        title="Relay"
        about="Passes requests on to a DHCP server in another network, instead of answering them here."
        empty="No relays."
        fresh={() => ({ interface: "", servers: [] })}
        columns={[
          { head: "Interface", cell: text("interface") },
          { head: "Servers", cell: (i) => <Words of={i.servers} /> },
        ]}
        fields={[
          { key: "interface", label: "Interface with the devices", type: "choice", options: names("interfaces") },
          { key: "servers", label: "DHCP servers", type: "list", options: fixedObjects, placeholder: "192.168.1.10", help: "IPv4 or IPv6 addresses. An IPv6 address is a DHCPv6 server" },
        ]}
      />
    </CollectionPage>
  );
}
