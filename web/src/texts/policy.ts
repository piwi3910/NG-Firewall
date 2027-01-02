import type { Topic } from "../help";

/** Help behind the question marks of policy.tsx. */
export const texts = {
  senderUse: { doc: "policies#source-nat", text: 
      "- Masquerade: translates to the address of the outgoing interface, also if it changes\n" +
      "- Static: translates to a fixed address\n" +
      "- No source NAT: keeps the original source address, for example towards a VPN\n" +
      "\n" +
      "The zone default masquerades IPv4 towards external zones. IPv6 is not translated by default.",
  },
  senderAddress: { doc: "policies#source-nat", text: "IPv4 or IPv6 address that replaces the source, such as `203.0.113.20`. It has to be routed to this firewall, otherwise replies do not arrive." },
  senderIpv6: { doc: "policies#source-nat", text: "Translates IPv6 to the address of the outgoing interface as well (NAT66). Only for a line without prefix delegation, such as a cellular backup." },
  wayOutNormal: { doc: "routing", text: "Uses the main routing table, as an exception from a policy further down that routes more traffic another way." },
  wayOutLines: { doc: "sd-wan", text: "SD-WAN links among which this traffic is distributed. Traffic to other sites uses the tunnels over these links." },
  wayOutInterface: { doc: "routing", text: "Interface through which the traffic leaves, for tunnels, PPPoE and DHCP, where the next hop is known. Without a destination in the policy, only traffic for the default route is affected, so internal networks stay reachable." },
  wayOutGateway: { doc: "routing", text: "IP address of the router to which the traffic is sent, such as `198.51.100.1`. It has to be in a connected network." },
  wayOutSite: { doc: "sd-wan", text: "Sends all matching traffic through this hub, also that to the internet, for example to use its internet breakout." },
  wayOutPrefer: { doc: "sd-wan", text: "Chooses among the links that meet the SLA: by the order in the list, which is the default, by lowest latency, jitter or loss, or by load sharing according to weight." },
  wayOutQuality: { doc: "sd-wan", text: "SLA profile with limits for latency, jitter and loss. A link that exceeds them is used only if no other meets them." },
  wayOutStrict: { doc: "sd-wan", text: "Drops the traffic while this path is down. Without it, the traffic falls back to the routing table. Use it for traffic that must never leave another way, for example outside a VPN." },
  ips: { doc: "intrusion-prevention", text: 
      "- Detect: raises an alert\n" +
      "- Prevent: also drops connections with attacks, from the severity in the settings on\n" +
      "- Disabled: no inspection\n" +
      "\n" +
      "Encrypted content is visible only with SSL inspection.",
  },
  logKeyword: { doc: "monitoring#search-the-log", text: "Text that is added to the log entries of this policy, to filter by it. Find them with `keyword:` followed by the text. It works only if logging is on." },
  sendToPool: { doc: "published-services#several-servers", text: "Load balancer with the servers, their health checks and the balancing method." },
  sendToCertificate: { doc: "certificates#which-service-uses-which", text: "TLS certificate that the firewall presents. It has to contain all hostnames below. With **Automatic (SNI)**, each hostname gets the certificate that contains it." },
  sendToHostNames: { doc: "published-services", text: "Hostnames in the HTTP Host header or TLS SNI, such as `www.example.com` or `*.example.com`. Several policies can share an address and port with different names. Empty matches any." },
  portForward: { doc: "home-network#port-forwards", text: "Destination NAT (DNAT): forwards connections to the firewall to one internal server, on the same or another port. To distribute them among several servers use a load balancer, and for websites the reverse proxy." },
  sendToAddress: { doc: "home-network#port-forwards", text: "Internal IPv4 or IPv6 address of the server, such as `192.168.1.10`. Give it a static address or a DHCP reservation." },
  sendToPort: { doc: "home-network#port-forwards", text: "Port on the server, such as `8080`. Empty keeps the original destination port." },
  loadBalancer: { doc: "published-services#several-servers", text: "Distributes connections among the servers of a load balancer, and leaves out those that fail the health check. It works at layer 4. For websites, the reverse proxy does it per request." },
  sendToMode: { doc: "published-services#several-servers", text: 
      "- TCP: forwards the connection unchanged\n" +
      "- TLS termination: decrypts any protocol over TLS\n" +
      "- TLS passthrough: selects by SNI without decrypting",
  },
  reverseProxy: { doc: "published-services#a-website", text: "Terminates HTTP and HTTPS for internal websites, selects the server by hostname and path, and presents the certificate. Needed for the web application firewall and pre-authentication." },
  sendToReverseProxy: { doc: "published-services#a-website", text: "Reverse proxy object with its own hostnames, certificate and load balancer. Without one, they are set directly in this policy." },
  sendToMode2: { doc: "published-services#a-website", text: "Protocol between clients and the firewall. HTTPS needs a certificate. With HTTP everything is readable on the way." },
  sendToPath: { doc: "published-services#one-website-several-policies", text: "Matches only requests below this path, such as `/shop`. Empty matches all. With several policies for one hostname, each path can have other servers and users." },
  sendToRedirectHttp: { doc: "published-services#a-website", text: "Also listens on port 80 and redirects to HTTPS. Recommended, as browsers and old links often start with HTTP." },
  webApplicationFirewallWaf: { doc: "web-firewall", text: "Inspects HTTP requests for attacks such as SQL injection and cross-site scripting, with the OWASP Core Rule Set. Needs the reverse proxy in the same policy." },
  webFirewallMode: { doc: "web-firewall", text: "Detect logs attacks without blocking, to find false positives first. Prevent answers them with an error." },
  webFirewallProfile: { doc: "web-firewall", text: "WAF profile with paranoia level, limits and exceptions. The default profile is level 1 without exceptions." },
  preAuthentication: { doc: "visitor-sign-in", text: "Users sign in at the firewall before any request reaches the server. The users and groups of the policy decide who is authorised. Needs the reverse proxy with HTTPS." },
  signInEnabled: { doc: "visitor-sign-in", text: "Shows the sign-in page of the firewall, with the methods that are set up on the page Authentication, including single sign-on and MFA." },
  signInOpenPaths: { doc: "visitor-sign-in#apps-that-cannot-show-a-page", text: "Paths that bypass authentication, with everything below them, such as `/api/webhook`. For apps and webhooks that cannot show a sign-in page. They are open to everyone." },
  signInPortal: { doc: "ssl-vpn#what-can-be-on-it", text: "Lists the server on the SSL VPN portal for authorised users. They then authenticate there." },
  malwareScanning: { doc: "malware-scanning", text: "Scans downloads for malware with ClamAV. Those over HTTPS are scanned only if the SSL inspection of this policy decrypts them." },
  antivirus: { doc: "malware-scanning#what-happens-to-a-file", text: 
      "- Detect: logs malware and lets it pass\n" +
      "- Block file: stops the download and shows a block page",
  },
  webFilter: { doc: "web-filter", text: "Applies a web filter profile, which blocks or allows websites by category and domain. It works by TLS server name, without decryption." },
  fileBlocking: { doc: "file-types#block-them-in-a-policy", text: "Refuses downloads of the chosen file types over HTTP, by name and by content. HTTPS needs full SSL inspection in the same policy." },
  blockFileTypes: { doc: "file-types#block-them-in-a-policy", text: "File type objects that clients cannot download. A program that is named `photo.jpg` is still recognized as a program. Uploads are not checked." },
  webFilter2: { doc: "web-filter", text: "Web filter profile. Without one, all websites are allowed that the policy allows." },
  sslInspection: { doc: "decryption", text: "Validates server certificates, or decrypts TLS so that intrusion prevention and malware scanning can inspect the content." },
  tls: { doc: "decryption", text: 
      "- Certificate inspection: blocks servers with an invalid certificate, without decrypting\n" +
      "- Full inspection: decrypts outbound connections. Clients have to trust the CA of the firewall\n" +
      "- Inbound inspection: decrypts connections to your own servers, with their certificate\n" +
      "\n" +
      "Decryption takes effect only together with intrusion prevention or malware scanning.",
  },
  aiGateway: { doc: "ai-gateway#programs-that-you-dont-set-up", text: "Redirects API requests to known AI services, such as Anthropic, OpenAI and Gemini, to the AI gateway, where profiles and budgets apply. The firewall decrypts these connections, so clients have to trust its CA." },
  ai: { doc: "ai-gateway#programs-that-you-dont-set-up", text: "Redirects requests to the AI gateway, or also blocks all other AI services and their websites." },
  tenantRestrictions: { doc: "company-accounts", text: "Lets users sign in to cloud services such as Google, Microsoft 365, ChatGPT, GitHub and Slack only with accounts of your organisation. The firewall decrypts these connections, so clients have to trust its certificate." },
  tenantRestriction: { doc: "company-accounts", text: "Tenant restriction with the services, their allowed tenants and the bypass of each. It wins over the one of the proxy." },
  trafficShaping: { doc: "bandwidth", text: "Applies a bandwidth limit and a priority (QoS). The first matching policy with a traffic shaper decides, even if another policy further down allows the traffic. So a policy with the action Continue can shape traffic for all others." },
  bandwidth: { doc: "bandwidth", text: "Traffic shaping profile with the limits and the priority. The zone default applies if none is chosen." },
  bandwidthFor: { doc: "bandwidth#limit-each-device", text: "Side whose download and upload the profile limits. Source is the side that opens the connection. Choose the destination for published servers. If the profile applies per address, the addresses of this side are counted." },
  policyRouting: { doc: "routing", text: "Policy-based routing (PBR): selects the next hop, interface or SD-WAN links for the matching traffic, in place of the routing table." },
  sourceNat: { doc: "policies#source-nat", text: "Translates the source address that the destination sees (SNAT, masquerade). The zone default is enough in most cases." },
  doSProtection: { doc: "limits", text: "Limits per source address against floods and port scans. With the action Continue, they also apply to traffic that no policy allows. IPv6 sources from the internet are counted by /64." },
  guardNewPerMinute: { doc: "limits#the-limits", text: "Maximum number of new connections per minute for each source, 1 to 1000000. A browser easily opens 100 for one website, so start high." },
  guardOpen: { doc: "limits#the-limits", text: "Maximum number of concurrent connections for each source, 1 to 1000000." },
  guardScans: { doc: "limits#the-limits", text: "Maximum number of different destinations per minute for each source. Every combination of address and port counts once. More indicate a scan. A single web page can contact dozens." },
  guardThen: { doc: "limits#the-limits", text: 
      "- Drop excess: refuses only the connections above the limit. This is the default\n" +
      "- Block source IP: refuses all new connections of the source from this zone for some time",
  },
  guardMinutes: { doc: "limits#the-limits", text: "How long a source stays blocked, in minutes, 1 to 525600. The default is 10." },
  schedule: { doc: "policies#policies-with-hours", text: "Activates the policy only within time ranges. Outside them it is skipped, and the next policies decide. At each change, open connections are evaluated again, and end if they are no longer allowed." },
  during: { doc: "time-ranges", text: "Time ranges in which the policy is active. One of them is enough." },
  matchTag: { doc: "tags", text: "Matches only connections with a tag, which a tagging rule or an earlier policy has set." },
  tags: { doc: "tags", text: "Tags to match. One of them is enough." },
  matchDscp: { doc: "tags", text: "Matches the DSCP value in the IP header of the first packet, which applications, phones and switches set for prioritization. Every device can set it, so it is no security criterion." },
  dscp: { doc: "tags", text: "DSCP values to match, such as `ef` for voice. One of them is enough." },
  setTag: { doc: "tags", text: "Replaces the tag of the connection, for traffic shaping and DSCP marking. Routing was decided before, so use a tagging rule if the tag should influence it." },
  addSourceToAddressObject: { doc: "devices#static-and-dynamic-objects", text: "Adds the source address of matching traffic to a dynamic address object for a limited time. Other policies can then refer to the object." },
  addSourceTo: { doc: "limits#block-port-scans-from-the-internet", text: "Dynamic address object that gets the source address, a few seconds after the match. For example, to block port scanners for a day with another policy." },
  addSourceMinutes: { doc: "limits#block-port-scans-from-the-internet", text: "Minutes until the address is removed after its last match, 1 to 525600. The default is 60." },
  sources: { doc: "policies#address-objects", text: "Source address objects. Empty matches any address of the zone." },
  users: { doc: "users", text: "Users and groups, identified by their devices, their sign-in or their VPN connection. Traffic of an unknown device never matches." },
  destinations: { doc: "policies#address-objects", text: "Destination address objects. Empty matches any address. In a policy with destination NAT, the address of the firewall to which clients connect." },
  services: { doc: "policies#services", text: "Destination services by protocol and port. Empty matches any. In a policy with destination NAT, the ports to which clients connect." },
  apps: { doc: "apps", text: "Applications and categories for application control, on any port. The first packets of a connection pass until the application is identified." },
  from: { doc: "policies#zones", text: "Source zone: where the traffic arrives." },
  to: { doc: "policies#zones", text: "Zone of the server after destination NAT. By default the routing table determines it." },
  from2: { doc: "policies#zones", text: "Source zone: where the traffic arrives. Any zone is possible only with the action Continue." },
  to2: { doc: "policies#zones", text: "Destination zone: where the traffic leaves. Choose the firewall itself for traffic to its own services. With destination NAT it is the zone of the server, and by default found by the route." },
  ruleSet: { doc: "policies#rule-sets", text: "Rule set that is evaluated at this point. If nothing in it matches, evaluation continues with the next policy." },
} satisfies Record<string, Topic>;
