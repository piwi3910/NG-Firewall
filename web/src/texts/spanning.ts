import type { Topic } from "../help";

/** Help behind the question marks of pages/spanning.tsx. */
const doc = "home-network#spanning-tree";
export const texts = {
  about: { doc, text: "Root bridge, and role and state of each port, of the bridges with a spanning tree. An alternate or backup port is a spare path: it is discarding to keep a loop open, and takes over when the other path fails." },
  protocol: { doc, text:
      "Keeps the bridge free of loops, also when somebody connects two ports to one unmanaged switch.\n\n" +
      "- RSTP (802.1w): reacts to a failed link within a second. Also works with switches that run STP or MSTP\n" +
      "- STP (802.1D): only for old switches that cannot cope with RSTP. A change takes up to 50 seconds\n" +
      "- Off: BPDUs pass the bridge, so that managed switches around it can still find a loop\n\n" +
      "New bridges get RSTP. An empty setting means Off, or RSTP for a bridge with two or more members in a cluster. Ports with a spanning tree do not use the fast path.",
  } satisfies Topic,
  priority: { doc, text: "Bridge priority, a multiple of 4096. The bridge with the lowest value becomes the root bridge, and with equal values the one with the lowest MAC address. The default is 61440, the worst, so that a switch is the root bridge: switches come with 32768. Lower it only if this firewall should be the root." },
  edgePorts: { doc, text: "Members that lead to end devices, also called PortFast. They forward as soon as the link is up. Other ports do so after 3 seconds without a BPDU. An edge port where a BPDU arrives becomes a normal port." },
  bpduGuard: { doc, text: "Shuts a member down when a BPDU arrives there, for ports where nobody may connect a switch. It gets another try after 5 minutes. Ports of containers and virtual machines always have it. Not for a port that leads to a switch of yours." },
  rootGuard: { doc, text: "Keeps a member from becoming the root port. When a better root bridge shows up there, the port is discarding as long as that lasts. For ports that lead to switches of others, while the root bridge is elsewhere." },
} satisfies Record<string, Topic>;
