import type { Topic } from "../help";

/** Help behind the question marks of pages/policies.tsx. */
export const texts = {
  policies: { doc: "policies#policies", text: 
      "Rules for traffic between zones, evaluated from top to bottom. The first match decides. Each zone pair ends with an implicit deny that cannot be removed.\n" +
      "\n" +
      "Services of the firewall itself, such as DHCP and VPN servers, open their ports automatically. 1:1 NAT and NAT64 are in the view Address translation.",
  },
  zoneDefaults: { doc: "policies#policies", text: "Settings for all policies between two zones that do not set their own: source NAT, intrusion prevention, traffic shaping and logging of the implicit deny." },
  from: { doc: "policies#zones", text: "Source zone. Any zone applies to traffic from all zones without a more specific default." },
  to: { doc: "policies#zones", text: "Destination zone. Choose the firewall itself for traffic to its own services." },
  bandwidth: { doc: "bandwidth", text: "Traffic shaping profile for allowed traffic between these zones, if the policy has none of its own." },
  quiet: { doc: "monitoring#search-the-log", text: "Does not log connections that the implicit deny drops. Useful on an external zone, where constant scans fill the log. They are then missing from reports and searches too." },
  forImplicitDeny: { doc: "monitoring#search-the-log", text: "Text in the log entries of the implicit deny between these zones, to filter by it." },
} satisfies Record<string, Topic>;
