import type { Topic } from "../help";

/** Help behind the question marks of pages/services.tsx. */
export const texts = {
  protocol: { doc: "policies#services", text: "IP protocol: TCP, UDP, both, ICMP or another one by its number." },
  ports: { doc: "policies#services", text: "Destination ports or ranges, such as `443` or `8000-8100`. Empty matches all ports of the protocol." },
  members: { doc: "policies#services", text: "Services in this group." },
  predefinedServices: { doc: "policies#services", text: "Predefined services with their usual ports. They cannot be edited. To change one, add a service with the same name, which then replaces it." },
} satisfies Record<string, Topic>;
