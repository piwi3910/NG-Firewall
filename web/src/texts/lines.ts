import type { Topic } from "../help";

/** Help behind the question marks of pages/lines.tsx. */
export const texts = {
  speedtest: { doc: "internet-lines", text: "Measures throughput, latency, packet loss and outages of WAN links over time. It only measures. For failover and link selection, use SD-WAN." },
  interface: { doc: "internet-lines", text: "WAN interface to measure. All tests go through it, whatever the default route is." },
  downloadMbit: { doc: "internet-lines#speed", text: "Contracted download rate in Mbit/s, as in the contract with the ISP. Results are compared with it. Without it, no alert about a slow line is sent." },
  uploadMbit: { doc: "internet-lines#speed", text: "Contracted upload rate in Mbit/s. Results are compared with it." },
  test: { doc: "internet-lines#speed", text: "Interval of automatic throughput tests. The default is once a day. Each saturates the link for about 20 seconds and moves about 1 GB at 1 Gbit/s, so choose manual tests for a metered connection." },
  time: { doc: "internet-lines#speed", text: "Local time of the first test of the day, such as `04:30`. Empty chooses a time at night, which differs between firewalls." },
  during: { doc: "time-ranges", text: "Tests only within these time ranges: once when one begins, and then at the chosen interval while it lasts. Use it in place of a time." },
  alertBelowPercent: { doc: "internet-lines#messages", text: "Alert threshold in percent of the contracted rate. The default is 70. Two tests in a row have to be below it. Tests while the link was in use do not count." },
  server: { doc: "internet-lines#speed", text: "URL of your own LibreSpeed server. Empty uses Cloudflare, which sees the public address of the line. The result cannot be higher than what the server and its connection handle." },
  ping: { doc: "internet-lines#outages", text: "IP address that is pinged every 10 seconds to measure latency, loss and outages. Empty uses 9.9.9.9, with 1.1.1.1 as fallback. Five lost probes in a row count as an outage." },
  bufferbloatControlSqm: { doc: "home-network#calls-and-games-on-a-busy-line", text: "Smart queue management (SQM) against bufferbloat. It shapes the WAN interface slightly below its real rate, so that the queue is in the firewall and not in the modem. Latency then stays low under load. Priorities in traffic shaping profiles depend on it." },
  interface2: { doc: "home-network#calls-and-games-on-a-busy-line", text: "WAN interface to shape. Its traffic bypasses the fast path, as every packet has to pass the queue. At several Gbit/s this needs a fast processor." },
  downloadMbit2: { doc: "home-network#calls-and-games-on-a-busy-line", text: "Shaped download rate in Mbit/s. Use 90 to 95 percent of the rate that the speed test measures. Too high a value has no effect, too low a one wastes bandwidth." },
  uploadMbit2: { doc: "home-network#calls-and-games-on-a-busy-line", text: "Shaped upload rate in Mbit/s. Use 90 to 95 percent of the rate that the speed test measures." },
  overhead: { doc: "home-network#calls-and-games-on-a-busy-line", text: "Link layer overhead in bytes that the line adds to each packet, -64 to 256. The default of 44 is safe for all common lines." },
} satisfies Record<string, Topic>;
