import type { Topic } from "../help";

/** Help behind the question marks of pages/tags.tsx. */
export const texts = {
  trafficTags: { doc: "tags", text: "Tagging rules set a tag (connection mark) on new connections as they arrive, before NAT and routing. Rules are evaluated in order, and the first match applies. Policies, policy routing and traffic shaping can match the tag." },
  from: { doc: "tags", text: "Zone in which the traffic arrives. Without one, traffic from all zones matches." },
  sources: { doc: "tags", text: "Source address objects. Empty matches any address." },
  destinations: { doc: "tags", text: "Destination address objects, as the sender addresses them, so before destination NAT. Empty matches any address." },
  services: { doc: "tags", text: "Services by protocol and port. Empty matches any service." },
  dscp: { doc: "tags", text: "DSCP values in the IP header of the first packet, such as `ef` for voice. Empty matches any value. Every device can set DSCP itself, so do not use it for security." },
  tag: { doc: "tags", text: "Tag that the connection gets, in both directions." },
  tags: { doc: "tags", text: "Named markers for connections and routes. On connections a tag is a firewall mark, in OSPF, IS-IS and RIP a route tag, and in BGP a community." },
  number: { doc: "tags", text: "Value of the tag, 1 to 4095, unique on this firewall. OSPF, IS-IS and RIP use it as the route tag." },
  dscp2: { doc: "tags", text: "Sets this DSCP value in all packets of tagged connections, so that switches, routers and traffic shaping prioritize them. These connections do not use the fast path." },
  routeNumber: { doc: "tags", text: "Route tag in OSPF, IS-IS and RIP, 1 to 4294967295, if other routers use a different value for the same purpose. Empty uses the number above." },
  community: { doc: "tags", text: "BGP community that represents the tag, such as `65001:100`. Needed to exchange the tag with BGP neighbors, as BGP has no route tags." },
} satisfies Record<string, Topic>;
