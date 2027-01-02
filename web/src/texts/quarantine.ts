import type { Topic } from "../help";

/** Help behind the question marks of pages/quarantine.tsx. */
export const texts = {
  quarantine: { doc: "quarantine", text: "Isolates or restricts an internal device for a limited time after an indicator of compromise. Traffic from and to it is dropped before the policies, and open connections end." },
  off: { doc: "quarantine#turn-it-on", text: "No rule is evaluated, and no device is cut off. Detections still raise their own alerts, and the preview below still shows what the rules would do." },
  monitor: { doc: "quarantine#monitor-first", text: "Evaluates the rules and raises an alert for each match, with the action that the rule would take. Only devices that an administrator quarantines are cut off." },
  on: { doc: "quarantine#turn-it-on", text:
      "Enforces the rules. The first time, this adds:\n" +
      "- the starter rules, which isolate only for reliable detections and alert for the rest\n" +
      "- all internal zones, if none are chosen\n" +
      "- an override for your own device, so that you do not lock yourself out\n" +
      "\n" +
      "The firewall does not see traffic within one network segment. Separate untrusted devices into zones of their own, or use the action Disconnect.",
  },
  rules: { doc: "quarantine#rules", text: "Evaluated from top to bottom for each detection. The first rule that matches and has reached its threshold decides.\n\nMatches counts the detections of the last 7 days that fit the rule, also below its threshold." },
  triggers: { doc: "quarantine#triggers", text:
      "Detections that count for this rule. One of them is enough.\n" +
      "- Attack: outbound event of intrusion prevention\n" +
      "- Threat: connection to an address on a threat feed\n" +
      "- Malware: infected file that the device transferred\n" +
      "- Decoy: connection to a honeypot\n" +
      "- DNS: tunneling or generated domain names\n" +
      "- Scan: host sweep or port scan\n" +
      "- Flood: limits of DoS protection in a policy exceeded\n" +
      "- Country and volume: anomalies of behaviour analytics\n" +
      "- Sign-in: repeated failed sign-ins to the firewall\n" +
      "- New device: a device that was never seen before",
  },
  severity: { doc: "quarantine#rules", text: "Minimum severity of an IPS signature. The default is major. Other triggers have no severity." },
  categories: { doc: "quarantine#rules", text: "Classification of the IPS signature, as the log shows it. Empty means all." },
  count: { doc: "quarantine#rules", text: "Number of detections by the same device that the rule needs within the time window. The default is 1." },
  withinMinutes: { doc: "quarantine#rules", text: "Time window for the threshold, 1 to 1440 minutes. The default is 60." },
  ruleZones: { doc: "quarantine#rules", text: "Limits the rule to devices in these zones. They must be monitored zones." },
  devices: { doc: "quarantine#rules", text: "Limits the rule to devices in these address objects." },
  users: { doc: "quarantine#rules", text: "Limits the rule to devices on which one of these users, or a member of these groups, is signed in." },
  action: { doc: "quarantine#actions", text:
      "- Alert: raises an alert only\n" +
      "- Restrict to internet: no access to internal networks. The internet, DNS and NTP stay available\n" +
      "- Isolate: no connections through the firewall\n" +
      "- Disconnect: isolates, and also blocks the device at switches and access points, through network integrations",
  },
  approval: { doc: "quarantine#approval", text: "Raises an alert and waits until an administrator approves. Until then the device keeps its access. A request expires after 24 hours, and a declined one is not repeated for 24 hours." },
  ruleMinutes: { doc: "quarantine#duration", text: "Duration after the last detection, 1 to 525600 minutes. Empty uses the default duration in the settings." },
  escalate: { doc: "quarantine#duration", text: "Doubles the duration for each earlier quarantine of the device in the last 30 days, up to 7 days. Quarantines that an administrator released do not count." },
  overrides: { doc: "quarantine#overrides", text: "Exceptions for single devices, for all rules or some of them. They also hold for devices that are in quarantine already." },
  overrideDevices: { doc: "quarantine#overrides", text: "Address objects, IP addresses, networks or MAC addresses. An IP address also covers the other addresses of the device that has it." },
  overrideRules: { doc: "quarantine#overrides", text: "Rules that the override applies to." },
  overrideAction: { doc: "quarantine#overrides", text:
      "- Exempt: the rules skip the device. If the override is for all rules, it can't be quarantined manually either\n" +
      "- Alert only: matching rules raise an alert and do not act",
  },
  reason: { doc: "quarantine#overrides", text: "Why the override exists, for whoever reviews it later." },
  until: { doc: "quarantine#overrides", text: "The override has no effect after this time. Empty means no end." },
  preview: { doc: "quarantine#see-what-the-rules-would-do", text: "Applies the rules in the draft to the detections of the last 7 days. The firewall records detections also while quarantine is off.\n\nTimes counts how often the device would have gone into quarantine. Thresholds count, but earlier decisions by administrators and growing durations do not." },
  history: { doc: "quarantine#history", text: "Quarantines and approval requests of the last 90 days, up to 20 for each device." },
  infrastructure: { doc: "quarantine#protected-infrastructure", text: "Rules only raise an alert for these devices, because other devices depend on them. An administrator can still quarantine them." },
  zones: { doc: "quarantine#turn-it-on", text: "Zones whose devices can go into quarantine, such as client networks. Leave out external zones, because everything there is on the internet." },
  minutes: { doc: "quarantine#duration", text: "Duration after the last detection for rules without their own, 1 to 525600 minutes. The default is 60." },
  protectInfrastructure: { doc: "quarantine#protected-infrastructure", text: "Rules only raise an alert for connected switches and access points, and for internal DNS, DHCP, NTP, authentication, log and backup servers in the configuration." },
  atSwitch: { doc: "quarantine#block-it-at-the-switch-too", text: "Applies the action Disconnect to every isolated device. It is then cut off from its own network segment too, and reaches neither this web interface nor the allowed destinations." },
  notice: { doc: "quarantine#what-the-user-sees", text: "Shows a page in the browser of an isolated device that says so. The operating system opens it like a captive portal. Pages with TLS fail, because the firewall has no certificate for them." },
  noticeText: { doc: "quarantine#what-the-user-sees", text: "Added to the page, such as whom to contact. Up to 500 characters." },
  allow: { doc: "quarantine#what-a-device-in-quarantine-can-do", text: "Destinations that devices in quarantine still reach, such as an update server for remediation. A policy has to allow the traffic as well." },
  address: { doc: "quarantine#quarantine-a-device-manually", text: "IP or MAC address of the device.\n\nQuarantine takes effect at once, without a commit, and ends open connections." },
  manualAction: { doc: "quarantine#actions", text:
      "- Restrict to internet: no access to internal networks. The internet, DNS and NTP stay available\n" +
      "- Isolate: no connections through the firewall\n" +
      "- Disconnect: isolates, and also blocks the device at switches and access points, through network integrations",
  },
  minutes2: { doc: "quarantine#duration", text: "Duration in minutes. Empty uses the default duration in the settings." },
  changeMinutes: { doc: "quarantine#duration", text: "New duration in minutes, from now on. Empty keeps the end as it is." },
  text: { doc: "quarantine#quarantine-a-device-manually", text: "Reason, for the log and the history." },
} satisfies Record<string, Topic>;
