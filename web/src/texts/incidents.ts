import type { Topic } from "../help";

/** Help behind the question marks of pages/incidents.tsx. */
export const texts = {
  incidents: { doc: "incidents", text: "Root cause correlation: statistics find deviations in measurements and service logs, and rules group them with events, dependencies and recent commits into one incident." },
  off: { doc: "incidents", text: "Nothing is evaluated, and the baselines and log patterns are not in memory." },
  on: { doc: "incidents#what-it-detects", text: "Detects, correlates and alerts. It never changes the configuration by itself." },
  feed: { doc: "incidents#work-on-an-incident", text:
      "Newest first, open ones on top. Resolved incidents stay for 30 days.\n" +
      "\n" +
      "- Alerted: open or resolved incidents that sent a notification\n" +
      "- Relevant: also those that are only listed here\n" +
      "- All: also weak signals that the rules ignored",
  },
  decision: { doc: "incidents#how-it-decides", text: "Fixed rules decide whether an incident is ignored, listed or sent as a notification. The reasons say which rule applied." },
  cause: { doc: "incidents#how-it-finds-the-cause", text: "From the dependencies between interfaces, lines, switches, devices and services, and from commits in the 10 minutes before. It is an inference, not proof." },
  commit: { doc: "incidents#after-a-commit", text: "The last commit within 10 minutes before the first signal. Related means that it changed the affected object, something it depends on, or the policies or routes towards it." },
  signals: { doc: "incidents#what-it-detects", text:
      "- Event: reported by the firewall, such as a link that went down\n" +
      "- Metric: deviates from its baseline\n" +
      "- Log: new error pattern, or a burst of a known one\n" +
      "- Forecast: a trend that leads to a fault",
  },
  sensitivity: { doc: "incidents#what-it-detects", text:
      "Threshold of the anomaly detection, as the distance from the median in robust standard deviations (MAD).\n" +
      "\n" +
      "- Low: 9, only large deviations\n" +
      "- Normal: 6, the default\n" +
      "- High: 4, also small deviations, with more false alarms\n" +
      "\n" +
      "Latency uses half of that, and must deviate for 10 minutes.",
  },
  analysis: { doc: "incidents#root-cause-analysis-by-the-assistant", text:
      "Root cause analysis by the model of the assistant.\n" +
      "\n" +
      "- On request: only with the button Analyze, the default\n" +
      "- Automatic: also by itself for alerted incidents and those with several kinds of signals, at most 10 in 24 hours\n" +
      "\n" +
      "It sends signals, status and log lines to the service that is set up for the assistant. A proposed fix always needs your approval.",
  },
} satisfies Record<string, Topic>;
