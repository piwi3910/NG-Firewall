import type { Topic } from "../help";

/** Help behind the question marks of pages/decoy.tsx. */
export const texts = {
  honeypot: { doc: "decoy", text: "Honeypot on unused addresses. Regular clients have no reason to connect there, so a connection is a strong sign of reconnaissance or lateral movement." },
  off: { doc: "decoy", text: "Unused addresses do not answer." },
  on: { doc: "decoy", text: "The firewall answers on the addresses below. Each connection raises an alert, and can trigger quarantine.\n\nDiscovery tools and apps that scan the network connect to it too. Watch the alerts for some days, and then add exceptions or use quarantine." },
  addresses: { doc: "decoy", text: "Unused IPv4 addresses in networks of the firewall, outside the DHCP range, such as `192.168.1.250`. One in each network is enough." },
  interface: { doc: "decoy", text: "Interface with an address from another router, if the honeypot is in its network. Choose an address that this router does not assign. Not needed in networks with a static address." },
} satisfies Record<string, Topic>;
