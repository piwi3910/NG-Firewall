import type { Topic } from "../help";

/** Help behind the question marks of pages/dnsfilter.tsx. */
export const texts = {
  malware: { doc: "dns-filtering", text: "Domains that distribute malware or serve as command and control servers for infected devices." },
  phishing: { doc: "dns-filtering", text: "Domains that steal credentials, and fraudulent shops." },
  adsAndTrackers: { doc: "dns-filtering", text: "Ad networks, and trackers that follow users across websites and apps." },
  adult: { doc: "dns-filtering", text: "Pornography and other adult content." },
  gambling: { doc: "dns-filtering", text: "Online casinos, betting and lotteries." },
  socialMedia: { doc: "dns-filtering", text: "Social networks such as Facebook, Instagram and TikTok, with the domains of their apps." },
  cryptomining: { doc: "dns-filtering", text: "Mining pools, and scripts that mine cryptocurrency in the browser of the visitor." },
  piracy: { doc: "dns-filtering", text: "Sites with unlicensed copies of films, music and software." },
  drugs: { doc: "dns-filtering", text: "Shops and sites about illegal drugs." },
  fakeNews: { doc: "dns-filtering", text: "Sites that are known for disinformation." },
  dating: { doc: "dns-filtering", text: "Dating websites and the domains of dating apps." },
  games: { doc: "dns-filtering", text: "Online games, gaming platforms and their stores." },
  suspiciousAction: { doc: "dns-filtering#suspicious-questions", text: 
      "Response to DNS tunneling and domain generation algorithms (DGA):\n" +
      "- Alert: lists the device and sends a notification. This is the default\n" +
      "- Alert and block the domain: also blocks the domain of a tunnel, for all clients. DGA names do not resolve anyway\n" +
      "\n" +
      "Quarantine can isolate the device as well.",
  },
  suspiciousHours: { doc: "dns-filtering#suspicious-questions", text: "Hours that the domain of a tunnel stays blocked after the last such query. The default is 24." },
  suspiciousIgnore: { doc: "dns-filtering#suspicious-questions", text: "Domains that are exempt from detection. Antivirus and content delivery services often encode data in names and would otherwise be reported. Domain lists work too." },
  allow: { doc: "dns-filtering", text: "Allowlist: domains with all their subdomains that are never blocked, whatever category or list contains them. Domain lists work too." },
  answer: { doc: "dns-filtering", text: 
      "Answer for a blocked name:\n" +
      "- Null address (`0.0.0.0`, `::`): clients give up at once. This is the default\n" +
      "- NXDOMAIN: the name does not exist\n" +
      "- REFUSED: some clients then ask another DNS server",
  },
  intercept: { doc: "dns-filtering", text: "Redirects plain DNS queries (port 53) to other servers back to this firewall, for devices with a fixed DNS server. Encrypted DNS (DoH, DoT) is not caught. Block the app category for it in a policy." },
  acceptTerms: { doc: "dns-filtering", text: "Accepts the license of lists that are free only for non-commercial use. Some categories have no other source. A company needs a license from the publisher of the list." },
  safeSearchGoogle: { doc: "dns-filtering", text: "Forces Google SafeSearch through DNS, which hides explicit results. Applies to all clients without a device group." },
  safeSearchBing: { doc: "dns-filtering", text: "Forces SafeSearch of Bing through DNS, which hides explicit results." },
  safeSearchDuckduckgo: { doc: "dns-filtering", text: "Forces safe search of DuckDuckGo through DNS, which hides explicit results." },
  safeSearchYoutube: { doc: "dns-filtering", text: "Restricted Mode of YouTube through DNS. Strict hides more videos than moderate. Both also hide comments." },
  customLists: { doc: "dns-filtering", text: "Custom blocklists and allowlists from a URL, in the formats of Pi-hole, AdGuard and hosts files. They apply to all clients, except those in a device group, which use only the lists of the group." },
  name: { doc: "dns-filtering", text: "Name of the list. Device groups refer to it." },
  kind: { doc: "dns-filtering", text: "Blocklist or allowlist. A name on an allowlist is not blocked, even if a category contains it." },
  url: { doc: "dns-filtering", text: "HTTP or HTTPS URL of a text file with one domain per line, in hosts format, or in AdGuard syntax." },
  refreshMinutes: { doc: "dns-filtering", text: "Interval between downloads in minutes, 5 to 43200. The default is 1440, once a day. If a download fails, the last version stays in use." },
  dnsFiltering: { doc: "dns-filtering", text: "Blocks domains by category and by list for all clients that use this firewall as their DNS server, whatever the app. It is based on Nexora. To filter by URL, or by user in a policy, use web filters." },
  off: { doc: "dns-filtering", text: "All names are resolved without filtering. Uses no memory." },
  on: { doc: "dns-filtering", text: "Checks each query against the categories and lists. Needs about 120 MB of memory. Kubernetes needs another 700 MB, once for all modules." },
  safeSearch: { doc: "dns-filtering", text: "Forces the filters for explicit results of search engines and YouTube, for all clients. Device groups have their own setting." },
  dgaAndDnsTunnelingDetection: { doc: "dns-filtering#suspicious-questions", text: "Detects DNS tunneling, which smuggles data out through DNS queries, and malware with a domain generation algorithm (DGA), which tries many random names. Both are found by behaviour and not by a list." },
  deviceGroups: { doc: "dns-filtering#other-rules-for-some-devices", text: "Separate filter settings for some clients. For a client in a group, only the categories and lists of the group apply, and not those for everyone." },
  name2: { doc: "dns-filtering#other-rules-for-some-devices", text: "Name of the group, such as `guests` or `students`." },
  networks: { doc: "dns-filtering#other-rules-for-some-devices", text: "Addresses and networks of the clients, such as `192.168.1.32/28`. If a client matches several groups, the most specific prefix applies. Use DHCP reservations for single devices." },
  categories: { doc: "dns-filtering#other-rules-for-some-devices", text: "Categories to block for this group. A category has to be on for groups on the page DNS filtering, otherwise it is missing here." },
  lists: { doc: "dns-filtering#other-rules-for-some-devices", text: "Custom lists that apply to this group." },
  allow2: { doc: "dns-filtering#other-rules-for-some-devices", text: "Domains that are not blocked for this group, in addition to the allowlist for everyone. Domain lists work too." },
} satisfies Record<string, Topic>;
