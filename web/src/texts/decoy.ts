import type { Topic } from "../help";

/** Help behind the question marks of pages/decoy.tsx. */
export const texts = {
  honeypot: { doc: "decoy", text: "Low-interaction honeypot on unused addresses. Regular clients have no reason to connect there, so a connection is a strong sign of reconnaissance or lateral movement." },
  off: { doc: "decoy", text: "Unused addresses do not answer. Earlier senders stay listed for 30 days." },
  on: { doc: "decoy", text: "The firewall answers on the addresses below. Each connection is recorded and raises an alert, at most one per sender and hour. It can also trigger quarantine.\n\nDiscovery tools and apps that scan the network connect too. Watch the senders for some days before you block them, and exempt known scanners." },
  senders: { doc: "decoy#see-who-connected", text: "Who completed a TCP connection to a decoy in the last 30 days. A ping or a blocked port does not count.\n\n- Services: what the sender connected to\n- Attempted: user names, requests and client software. Passwords are never stored\n- Hits: number of connections\n\nSelect a sender to see each decoy and port." },
  policy: { doc: "decoy#use-the-senders-in-policies", text: "Creates a policy for all senders. It uses an address object of the type honeypot, which adds each new sender by itself and removes it 24 hours after its last hit." },
  hits: { doc: "decoy#see-who-connected", text: "One line for each decoy and port. Attempted holds the first 20 different user names, requests and clients." },
  addresses: { doc: "decoy", text: "Unused IPv4 addresses in networks of the firewall, outside the DHCP range, such as `192.168.1.250`. One in each network is enough." },
  interface: { doc: "decoy", text: "Interface with an address from another router, if the honeypot is in its network. Choose an address that this router does not assign. Not needed in networks with a static address." },
  services: { doc: "decoy#services-and-exceptions", text: "TCP services that the decoys emulate. Other ports stay silent. Empty means all 11.\n\nChoose what fits the network: SMB and RDP look like a Windows server, SSH and HTTP like an appliance." },
  exceptions: { doc: "decoy#services-and-exceptions", text: "Address objects with authorized scanners, such as a vulnerability scanner or a monitoring server. The decoys answer them, but their connections are not recorded, raise no alert and do not trigger quarantine." },
} satisfies Record<string, Topic>;
