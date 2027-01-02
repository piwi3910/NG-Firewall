import type { Topic } from "../help";

/** Help about bufferbloat control (SQM), on the page Traffic shaping, in the dialog of an interface and at the speed test. */
export const texts = {
  sqm: { doc: "bandwidth#bufferbloat-control-sqm", text:
      "Smart queue management (SQM) per WAN interface and in both directions. It shapes the interface slightly below the rate of the line, so that the queue builds up in the firewall and not in the modem or at the ISP. Latency then stays low while the line is saturated.\n" +
      "\n" +
      "- Queue: CAKE, a successor of fq_codel. Each flow has its own queue, and hosts behind NAT share the rate fairly\n" +
      "- Priority: four classes by DSCP (diffserv4). The queue priority of a traffic shaping profile only works on an interface with SQM\n" +
      "- Throughput: limited to these rates, about 5 to 10 percent below the line\n" +
      "- Fast path: all traffic of the physical port goes through the CPU, also that of other VLANs on it\n" +
      "\n" +
      "Off by default. Use it if the speed test shows much higher latency under load.",
  },
  interface: { doc: "bandwidth#bufferbloat-control-sqm", text: "Interface with the address of the WAN link. With PPPoE, that is the PPPoE interface and not its port. Each interface can be in the list once." },
  download: { doc: "bandwidth#bufferbloat-control-sqm", text: "Shaped receive rate in Mbit/s, 1 to 100000. Use 90 to 95 percent of the rate that the speed test measures without SQM, such as 900 for 950 measured. Too high a value has no effect, as the queue stays at the ISP. Too low a one wastes bandwidth." },
  upload: { doc: "bandwidth#bufferbloat-control-sqm", text: "Shaped send rate in Mbit/s, 1 to 100000. Use 90 to 95 percent of the rate that the speed test measures without SQM. On asymmetric lines this direction usually causes most of the latency." },
  overhead: { doc: "bandwidth#bufferbloat-control-sqm", text: "Link layer overhead in bytes that the line adds to each packet, -64 to 256. CAKE counts it, so that small packets do not exceed the rate. The default of 44 is safe for all common lines. Ethernet or fiber without PPPoE needs less, such as 38." },
} satisfies Record<string, Topic>;
