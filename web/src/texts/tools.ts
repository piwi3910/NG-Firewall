import type { Topic } from "../help";

/** Help behind the question marks of pages/tools.tsx. */
export const texts = {
  source: { doc: "monitoring#look-closer", text: "Source IP address to simulate, such as `192.168.1.10`. Its zone follows from the routing table." },
  destination: { doc: "monitoring#look-closer", text: "Destination IP address as the sender addresses it, so before destination NAT." },
  protocol: { doc: "monitoring#look-closer", text: "IP protocol to simulate." },
  port: { doc: "monitoring#look-closer", text: "Destination port." },
  app: { doc: "monitoring#look-closer", text: "Application to assume. Without one, policies that match applications are skipped." },
  dscp: { doc: "monitoring#look-closer", text: "DSCP value of the packet. Matters only for policies and tagging rules that match one." },
  draft: { doc: "monitoring#look-closer", text: "Evaluates the draft in place of the running configuration, to test a change before the commit." },
  policyLookup: { doc: "monitoring#look-closer", text: "Policy lookup: simulates a connection and shows the zone, NAT, route and the policy that matches. No packet is sent." },
  interface: { doc: "monitoring#look-closer", text: "Interface on which packets are captured." },
  format: { doc: "monitoring#look-closer", text: "A text summary in the browser, or a pcap file for Wireshark." },
  address: { doc: "monitoring#look-closer", text: "Captures only packets from or to this address or network. Empty captures all." },
  protocol2: { doc: "monitoring#look-closer", text: "Captures only this protocol." },
  port2: { doc: "monitoring#look-closer", text: "Captures only packets from or to this port. Empty captures all." },
  seconds: { doc: "monitoring#look-closer", text: "Stops the capture after this time." },
  packets: { doc: "monitoring#look-closer", text: "Stops the capture after this number of packets." },
  packetCapture: { doc: "monitoring#look-closer", text: "Packet capture (tcpdump). Captures contain the content of unencrypted connections. On a VLAN, bridge or PPPoE interface the fast path is off while it runs, which can reduce throughput." },
} satisfies Record<string, Topic>;
