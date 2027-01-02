import type { Topic } from "../help";

/** Help behind the question marks of pages/home.tsx. */
export const texts = {
  trafficShaping: { doc: "bandwidth", text: "Traffic shaping profiles: bandwidth limits and priorities. A profile has no effect until a policy uses it. The same profile can be in several policies. Bufferbloat control (SQM) below is separate: it applies to a whole WAN interface, without a policy." },
  downloadMbit: { doc: "bandwidth", text: "Maximum rate towards the side that opened the connection, in Mbit/s, 1 to 100000. For a client that opens connections to the internet this is its download. Empty sets no limit." },
  uploadMbit: { doc: "bandwidth", text: "Maximum rate from the side that opened the connection, in Mbit/s, 1 to 100000. For a client that opens connections to the internet this is its upload. Empty sets no limit." },
  share: { doc: "bandwidth#limit-each-device", text: 
      "- Shared by all sessions: every policy with this profile shares one limit\n" +
      "- Per source IP: every source address gets the full rate for itself",
  },
  priority: { doc: "bandwidth#bufferbloat-control-sqm", text: 
      "Queue for the traffic while a shaped WAN interface is congested, in both directions. Low suits backups and downloads, high video, and highest voice. Without one, the DSCP value of the packets decides.\n" +
      "\n" +
      "It works only if bufferbloat control (SQM) is on for that interface.",
  },
  account: { doc: "home-network#with-a-dns-account", text: "Credentials of the DNS provider, stored once and also used for ACME DNS-01 challenges of certificates. Without an account, sign in here with a user name or token." },
  dynamicDns: { doc: "home-network#a-name-for-your-address", text: "Updates DNS records at a provider whenever the public address of an interface changes. For VPN clients and published servers on a line without a static address." },
  hostname: { doc: "home-network#a-name-for-your-address", text: "Fully qualified domain name to update, such as `fw.example.com`. It has to exist at the provider, or the provider has to allow that it is created." },
  interface: { doc: "home-network#a-name-for-your-address", text: "Interface whose public address is published, usually the WAN interface. If it has a private or CGNAT address, the record will not be reachable from the internet." },
  provider: { doc: "home-network#a-name-for-your-address", text: "Dynamic DNS service or DNS provider. For one that is not in the list, use the generic DynDNS2 protocol, RFC 2136 (nsupdate), or a custom URL." },
  hostPart: { doc: "home-network#a-name-for-your-address", text: "Interface ID of a device, such as `::10`. Publishes an AAAA record of the current prefix and this ID, for a server behind a changing prefix. Choose the interface to which the device is connected. No A record is published then." },
  ipv6: { doc: "home-network#a-name-for-your-address", text: "Publishes an AAAA record with the IPv6 address of the interface, in addition to the A record." },
  mDNSRepeater: { doc: "home-network#printers-chromecast-and-airplay-in-another-network", text: "mDNS reflector (Bonjour, DNS-SD): repeats service announcements between networks, so that clients find printers, AirPlay and Chromecast in another VLAN. It forwards only the discovery. The connections themselves need a policy." },
  interfaces: { doc: "home-network#printers-chromecast-and-airplay-in-another-network", text: "Interfaces between which mDNS is reflected. Choose at least two. Empty turns the reflector off. Leave out guest networks that should not see the devices of others." },
  igmpProxy: { doc: "home-network#television-of-the-provider", text: "IGMP and MLD proxy for multicast IPTV: forwards the channels that receivers join from the upstream to the downstream interfaces. A policy from the zone of the ISP to the one of the receivers is needed too." },
  upstream: { doc: "home-network#television-of-the-provider", text: "Interface on which the ISP delivers multicast, often a VLAN of its own." },
  downstream: { doc: "home-network#television-of-the-provider", text: "Interfaces with IPTV receivers. Switches there should support IGMP snooping, otherwise every port gets the streams." },
  ipv6_2: { doc: "home-network#television-of-the-provider", text: "Also proxies IPv6 multicast with MLD. Only needed if the ISP delivers channels over IPv6." },
} satisfies Record<string, Topic>;
