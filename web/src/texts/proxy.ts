import type { Topic } from "../help";

/** Help behind the question marks of pages/proxy.tsx. */
export const texts = {
  proxy: { doc: "proxy", text: "Explicit forward proxy for clients: HTTP, HTTPS (CONNECT), SOCKS 4 and 5, and FTP. To publish internal servers, use the reverse proxy." },
  off: { doc: "proxy", text: "Clients connect directly. Nothing runs." },
  on: { doc: "proxy#turn-it-on", text: "Clients in the chosen zones can use the proxy. Direct connections are still possible as far as the policies allow them.\n\nThe same policies apply as without the proxy, with their web filters, SSL inspection and malware scanning. It gives no access to destinations that are blocked for direct connections." },
  from: { doc: "proxy#turn-it-on", text: "Zones whose clients may use the proxy. Never choose an external zone, as an open proxy is abused within hours." },
  sources: { doc: "proxy#turn-it-on", text: "Source address objects that may use the proxy. Empty allows all clients in these zones." },
  protocols: { doc: "proxy#turn-it-on", text: "Protocols that the proxy serves: HTTP with CONNECT for HTTPS, SOCKS 4 and 5, and FTP. Empty enables all three." },
  signIn: { doc: "proxy#ask-people-to-sign-in", text: "Requires proxy authentication with a user of this firewall. Policies and the log then know the user, also on shared computers." },
  announce: { doc: "proxy#let-devices-find-it", text: "Web Proxy Auto-Discovery: publishes a PAC file at `/proxy.pac` and announces it with DHCP option 252. Only clients that detect proxies automatically use it." },
  blockSites: { doc: "proxy#settings", text: "Domains and URLs that the proxy refuses: `example.com` with all subdomains, `example.com/games`, or `*/ads/` for a path on any site. Paths can be matched only in unencrypted requests. For categories, use a web filter. Domain lists work too." },
  webFilter: { doc: "proxy#filters", text: "Web filter profile for every client of the proxy. It applies before the policies, whose own web filters still count. Blocked sites get a page that says so, except over HTTPS and SOCKS, where the connection ends." },
  blockApps: { doc: "proxy#filters", text: "Applications or whole categories that the proxy refuses, by the domain that the client asks for and by the first data of the connection. To block by user, use application control in a policy." },
  blockFileTypes: { doc: "proxy#filters", text: "File type objects that the proxy does not pass on, by name and by content. Works for FTP and unencrypted HTTP. For HTTPS, block them in a policy with full SSL inspection." },
  blockFiles: { doc: "proxy#filters", text: "Extensions from before there were file type objects, such as `exe`. They keep working and go by name only. Blocked file types also check the content. Empty this list and the field disappears." },
  ftpReadOnly: { doc: "proxy#settings", text: "Blocks FTP commands that upload, rename or delete files." },
  httpPort: { doc: "proxy#settings", text: "TCP port for HTTP and CONNECT, 1024 to 65535. The default is 3128." },
  socksPort: { doc: "proxy#settings", text: "TCP port for SOCKS 4 and 5, 1024 to 65535. The default is 1080." },
  ftpPort: { doc: "proxy#settings", text: "TCP port for FTP clients, 1024 to 65535. The default is 2121." },
  tag: { doc: "proxy#allow-the-internet-only-through-the-proxy", text: "Tag on all connections of the proxy. Policies that match it can allow internet access only through the proxy." },
  tenantRestriction: { doc: "proxy#settings", text: "Accounts that proxy clients can use in cloud services, for connections whose policy has no tenant restriction of its own. Needs SSL inspection, and clients have to trust its certificate." },
} satisfies Record<string, Topic>;
