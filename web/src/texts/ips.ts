import type { Topic } from "../help";

/** Help behind the question marks of pages/ips.tsx. */
export const texts = {
  intrusionPrevention: { doc: "intrusion-prevention", text: "Signature-based intrusion detection and prevention (IDS/IPS) with Suricata, for the traffic of policies that ask for it. It sees the content of TLS connections only if the policy decrypts them." },
  off: { doc: "intrusion-prevention", text: "Traffic is not inspected. Uses no memory." },
  detectIds: { doc: "intrusion-prevention", text: "IDS mode: logs attacks without blocking. Run it for some days to find false positives before you block.\n\nNeeds 450 to 700 MB of memory, and Kubernetes about 550 MB, once for all modules. Traffic passes uninspected while the engine starts, unless it is set to fail closed." },
  preventIps: { doc: "intrusion-prevention", text: "IPS mode: also drops connections with attacks from the severity below on.\n\nNeeds 450 to 700 MB of memory, and Kubernetes about 550 MB, once for all modules. Traffic passes uninspected while the engine starts, unless it is set to fail closed." },
  blockSeverity: { doc: "intrusion-prevention", text: "Minimum severity of signatures that block, in policies that are set to block. Signatures below it only raise an alert. The default is major." },
  onFailure: { doc: "intrusion-prevention", text: 
      "Failure mode while the engine starts or is down, for policies that block:\n" +
      "- Fail open: traffic passes without inspection. This is the default\n" +
      "- Fail closed: traffic is dropped",
  },
  homeNetworks: { doc: "intrusion-prevention", text: "`HOME_NET` of Suricata: the networks to protect, from which signatures derive the direction of an attack. Empty uses private networks and those of this firewall." },
  updateHours: { doc: "intrusion-prevention", text: "Interval between signature updates in hours, 1 to 720. The default is 24." },
  sources: { doc: "intrusion-prevention", text: "Signature sources. Empty uses the free ET Open rules of Emerging Threats. If you add one, list all that you want, as ET Open is then no longer added by itself." },
  catalog: { doc: "intrusion-prevention#more-sources-of-signatures", text: "Ready-made source. Sources that need a key use your own account or subscription. Choose Custom URL for any other file." },
  key: { doc: "intrusion-prevention#more-sources-of-signatures", text: "Your key for this source, such as an Auth-Key of abuse.ch, an oinkcode of Snort or the code of an ET Pro subscription. It is stored encrypted." },
  categories: { doc: "intrusion-prevention#categories", text: "Changes the action of a whole category, or looks for it only in some zones. Overrides of single signatures win over their category." },
  category: { doc: "intrusion-prevention#categories", text: "Name of the category as in the table above, such as `malware`, `games` or `p2p`. It is the name of the rules file without the name of its maker." },
  categoryZones: { doc: "intrusion-prevention#categories", text: "Only look for this category in traffic of the networks behind these zones. Empty means all inspected traffic." },
  name: { doc: "intrusion-prevention", text: "Name of the signature source." },
  url: { doc: "intrusion-prevention", text: "URL of a `.rules` file for Suricata 8, or a `.tar.gz` with such files. " },
  exceptions: { doc: "intrusion-prevention", text: "Changes the action of single signatures, for example to suppress a false positive." },
  signature: { doc: "intrusion-prevention", text: "Signature ID (SID). It is in the log entry of the alert." },
  action: { doc: "intrusion-prevention", text: 
      "- Off: turns the signature off\n" +
      "- Detect (IDS): alert only\n" +
      "- Prevent (IPS): drops the traffic where the policy blocks, whatever the severity is",
  },
  policies: { doc: "intrusion-prevention", text: "Setting of each policy for intrusion prevention. Policies that follow their zones use the zone defaults on the page Policies." },
} satisfies Record<string, Topic>;
