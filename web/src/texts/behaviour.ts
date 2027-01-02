import type { Topic } from "../help";

/** Help behind the question marks of pages/behaviour.tsx. */
export const texts = {
  behaviourAnalytics: { doc: "unusual-behaviour", text: "Anomaly detection: learns a baseline for each device from the reports, and alerts on deviations. It needs reporting to be on." },
  off: { doc: "unusual-behaviour", text: "No baselines are learned." },
  on: { doc: "unusual-behaviour#what-it-notices", text: "Raises alerts. It does not block, but quarantine can use it as a trigger." },
  checks: { doc: "unusual-behaviour#what-it-notices", text: 
      "- Country: connection to a country where the device never connected before\n" +
      "- Volume: far more upload to the internet than usual, a sign of data exfiltration\n" +
      "- Scan: many hosts or ports in a short time\n" +
      "\n" +
      "Empty enables all.",
  },
  learnDays: { doc: "unusual-behaviour#what-it-notices", text: "Learning period: number of days on which a device was active before it is evaluated, 1 to 30. The default is 7. Earlier reports count too." },
  exceptions: { doc: "unusual-behaviour", text: "Address objects that never raise this alert, such as a vulnerability scanner or a monitoring system." },
} satisfies Record<string, Topic>;
