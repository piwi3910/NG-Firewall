import type { Topic } from "../help";

/** Help behind the question marks of pages/sdwan.tsx. */
export const texts = {
  wanLinks: { doc: "sd-wan", text: "WAN links that SD-WAN monitors all the time. Latency, jitter and packet loss are measured on each, and policies and site-to-site tunnels use the best one." },
  interface: { doc: "sd-wan", text: "WAN interface of this link, such as an Ethernet port with a static address, DHCP, PPPoE or a cellular modem." },
  gateway: { doc: "sd-wan", text: "IP address of the next hop on this link. Leave it empty for PPPoE and DHCP, where the ISP provides it." },
  targets: { doc: "sd-wan", text: 
      "Health check targets: public IP addresses that answer ping, such as `9.9.9.9`. The link is up while at least one answers. Use two from different operators, so that an outage of one is not taken for an outage of the link.\n" +
      "\n" +
      "Empty counts the link as up, and only the tunnels over it are measured.",
  },
  number: { doc: "sd-wan", text: "Link ID for site-to-site tunnels, 1 to 4. It has to match the number of this link in the entry of this site. Traffic between sites prefers the lowest. Not needed without other sites." },
  weight: { doc: "sd-wan", text: "Weight for load sharing, 1 to 100. The default is 1. A link with weight 3 gets three times as many connections as one with weight 1. Only used by policies that share the traffic among links." },
  slaProfiles: { doc: "sd-wan", text: "SLA profiles: limits for latency, jitter and packet loss. Policies and site-to-site traffic refer to one. A link that does not meet the limits is used only if no other does." },
  latencyMs: { doc: "sd-wan", text: "Maximum round-trip time in milliseconds. Voice and video need about 150 ms or less. Empty ignores the latency." },
  jitterMs: { doc: "sd-wan", text: "Maximum variation of the round-trip time in milliseconds. Voice needs about 30 ms or less. Empty ignores the jitter." },
  lossPercent: { doc: "sd-wan", text: "Maximum packet loss in percent, 1 to 100. Voice suffers from 1 percent on. Empty ignores the loss." },
  sites: { doc: "sd-wan", text: "All sites of the SD-WAN, including this one. Encrypted tunnels are built over every combination of links. Enter the same list on every firewall, or distribute it with central management." },
  publicKey: { doc: "sd-wan", text: "Public key of the firewall at that site. It is shown on this page there, and by `show sdwan`. The private key never leaves that firewall." },
  networks: { doc: "sd-wan", text: "Subnets at that site that other sites can reach, such as `10.1.0.0/16`. Each subnet can belong to one site only. Routes to them are added automatically." },
  hub: { doc: "sd-wan", text: "Hub ID, 1 to 4. All sites connect to the hubs, which forward traffic between sites. The lowest number is preferred, and the others take over when it fails. Empty makes the site a spoke." },
  direct: { doc: "sd-wan", text: "Builds direct spoke-to-spoke tunnels to all other sites that have this on too. Otherwise traffic between two spokes goes through a hub." },
  lines: { doc: "sd-wan", text: "WAN links of that site with their number and public address. Leave the address empty for a link that cannot be reached from the internet, such as one behind CGNAT. Of two sites that connect, at least one needs an address." },
  number2: { doc: "sd-wan", text: "Link ID, 1 to 4, the same as at the site itself." },
  address: { doc: "sd-wan", text: "Public FQDN or IP address of the site on this link. Empty if it has none, such as with cellular or CGNAT." },
  defaultLines: { doc: "sd-wan", text: "Links for all traffic without policy routing, including that of the firewall itself, in order of preference. The first that is up replaces the default route. Empty leaves the routing table unchanged." },
  name: { doc: "sd-wan", text: "Name of this firewall in the list of sites. Empty builds no tunnels, and SD-WAN then only monitors and selects internet links." },
  zone: { doc: "sd-wan", text: "Zone of the site-to-site tunnels. Policies from and to it control the traffic between sites. Without a zone nothing passes." },
  siteQuality: { doc: "sd-wan", text: "SLA profile for traffic between sites. The first link that meets it is used. Without one, any link that is up will do. Policies can ask for another profile." },
  port: { doc: "sd-wan", text: "First of 80 consecutive UDP ports for the tunnels. The default is 51900, so up to 51979. It has to be the same on every firewall, and open on a router in front of it." },
  intervalMs: { doc: "sd-wan", text: "Interval between health check probes in milliseconds, 100 to 60000. The default is 500. Shorter intervals detect failures sooner and use more data, which matters on cellular links." },
  failures: { doc: "sd-wan", text: "Number of probes in a row that have to fail before a link counts as down, and succeed before it is up again. The default is 5. With the default interval, failover takes about 2.5 seconds." },
  enabled: { doc: "sd-wan", text: "WAN acceleration for TCP between sites: a local proxy at each side, congestion control for lossy lines, and compression. Useful on links with high latency or packet loss. The firewall at the other site needs it too." },
  uncompressed: { doc: "sd-wan", text: "Turns compression off for what this site sends. Saves CPU time on fast links. Data that is already encrypted or compressed does not shrink anyway." },
  services: { doc: "sd-wan", text: "Accelerates only these services. Empty accelerates all TCP connections between sites." },
  exceptServices: { doc: "sd-wan", text: "Services that are never accelerated, for example an application that does not tolerate a TCP proxy." },
  exceptAddresses: { doc: "sd-wan", text: "Address objects whose connections are not accelerated, on either side of the connection." },
  sdWan: { doc: "sd-wan", text: "Combines several internet links with health checks, SLA-based path selection and failover, and connects sites with encrypted tunnels that follow the best link. Policies choose the links for their traffic." },
  wanOptimization: { doc: "sd-wan", text: "WAN optimisation for TCP connections between sites, for links that are slow, long or lose packets. Both firewalls need it. Policies still decide which traffic may pass." },
} satisfies Record<string, Topic>;
