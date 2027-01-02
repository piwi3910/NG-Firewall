import type { Topic } from "../help";

/** Help behind the question marks of pages/threatcenter.tsx and feeds.tsx. */
export const texts = {
  threatCenter: { doc: "threat-center", text: "Threats that all protections found, in one live feed: intrusion prevention, threat blocking, DNS filtering, web filters, malware scanning, the WAF, DoS protection, the honeypot, quarantine and the automatic blocklist.\n\nDNS and web filters only count their security categories, such as malware and phishing. Nothing about this traffic leaves the firewall." },
  summary: { doc: "threat-center", text: "Counted from the log in memory, which holds the newest 20,000 entries or more, and from the DNS filter. On a busy firewall it can begin later than 24 hours ago." },
  feed: { doc: "threat-center#watch-threats-live", text: "New threats appear at the top within seconds. Click one for its details, and to allow or block what it is about.\n\n- blocked: the traffic was stopped\n- detected: it was only logged, for example by IPS in detect mode" },
  decide: { doc: "threat-center#allow-or-block-from-the-feed", text: "Takes effect at once as a version of its own. Other changes in the draft stay there. Undo it on the page History." },
  sources: { doc: "threat-center#signatures-and-lists", text: "Signature sets, address lists and DNS blocklists in the running configuration. Downloads only fetch a file. They never send anything about your traffic." },
  catalogue: { doc: "threat-center#add-a-source", text: "Ready-made signature sources for intrusion prevention, and address lists for threat blocking. They are downloaded from their makers. Where a key is needed, it is your own account or subscription, whose terms you agree to there." },
  key: { doc: "threat-center#add-a-source", text: "Your key for this source: an API key, token, oinkcode or the code of a subscription. It is stored encrypted and only sent to the host of the source." },
  username: { doc: "threat-center#add-a-source", text: "User name of the integration, as the console of the maker shows it." },
  url: { doc: "threat-center#add-a-source", text: "Address of your integration, as the console of the maker shows it. It has to use https." },
  format: { doc: "threat-center#a-server-with-taxii-or-misp", text: "- List: one address, network or range in each line\n- TAXII 2.1: a collection with STIX indicators\n- MISP: published attributes ip-src and ip-dst that are marked for detection" },
  username2: { doc: "threat-center#a-server-with-taxii-or-misp", text: "Account for the feed, sent with the key as HTTP basic authentication. Empty if it needs none." },
  keyHeader: { doc: "threat-center#a-server-with-taxii-or-misp", text: "HTTP header that carries the key, such as `X-API-Key`. Empty sends it as a bearer token, or as the password next to a user name." },
} satisfies Record<string, Topic>;
