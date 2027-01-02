import type { Topic } from "../help";

/** Help behind the question marks of pages/quarantine.tsx. */
export const texts = {
  quarantine: { doc: "quarantine", text: "Isolates an internal device for a limited time after an indicator of compromise. Traffic from and to it is dropped before the policies." },
  off: { doc: "quarantine", text: "Detections raise an alert only." },
  on: { doc: "quarantine#what-a-device-in-quarantine-can-do", text: "Isolates devices automatically. A device keeps its address, but has no connections through the firewall in either direction.\n\nThe firewall does not see traffic within one network segment. Separate untrusted devices into zones of their own, or also block at the switch." },
  zones: { doc: "quarantine", text: "Zones whose devices can be isolated, such as client networks. Leave out the external zone." },
  reasons: { doc: "quarantine#what-puts-a-device-there", text: 
      "Triggers:\n" +
      "- Attack: intrusion prevention finds an attack from the device\n" +
      "- Threat: it contacts an address on a threat feed\n" +
      "- Honeypot: it connects to a honeypot\n" +
      "- DNS: tunneling or generated names\n" +
      "- Country and volume: unusual behaviour\n" +
      "- Scan: many hosts or ports\n" +
      "- Flood: limits of a policy are exceeded\n" +
      "\n" +
      "Empty uses attack only. Threat feeds and behaviour have more false positives.",
  },
  severity: { doc: "quarantine#what-puts-a-device-there", text: "Minimum severity of an intrusion prevention signature that triggers quarantine. The default is major." },
  minutes: { doc: "quarantine#letting-a-device-back", text: "Duration in minutes after the last trigger, 1 to 525600. The default is 60." },
  atSwitch: { doc: "quarantine#block-it-at-the-switch-too", text: "Also blocks the device at switches and access points, through network integrations. It is then isolated from its own network segment too, and reaches neither this web interface nor the exceptions below." },
  exceptions: { doc: "quarantine", text: "Address objects that are never isolated, such as servers that have to stay available." },
  allow: { doc: "quarantine#what-a-device-in-quarantine-can-do", text: "Destinations that isolated devices still reach, such as an update server for remediation. A policy has to allow the traffic as well." },
  address: { doc: "quarantine", text: "IP or MAC address of the device.\n\nQuarantine takes effect at once, without a commit, and ends open connections." },
  minutes2: { doc: "quarantine", text: "Duration in minutes. Empty uses the one in the settings." },
  text: { doc: "quarantine", text: "Reason, for the log and the list." },
} satisfies Record<string, Topic>;
