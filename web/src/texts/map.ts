import type { Topic } from "../help";

/** Help behind the question marks of pages/map.tsx. */
export const texts = {
  networkMap: { doc: "devices#see-your-network", text: "Topology of internet lines, switches, access points and devices, from ARP, LLDP and network integrations. Select a device to trace its traffic." },
} satisfies Record<string, Topic>;
