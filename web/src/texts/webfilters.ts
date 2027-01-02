import type { Topic } from "../help";

/** Help behind the question marks of pages/webfilters.tsx. */
export const texts = {
  webFilters: { doc: "web-filter", text: "Web filter profiles by category and domain. They take effect in the policies that use them, so different users and networks can have different ones. They work without TLS decryption." },
  onlyAllowed: { doc: "web-filter", text: "Default deny: blocks all websites except the allowed ones below. Websites often load content from other domains, so check the log for what else has to be allowed." },
  categories: { doc: "web-filter#where-the-lists-come-from", text: "Categories of websites to block. The lists are updated automatically." },
  block: { doc: "web-filter", text: "Domains to block in addition, such as `example.com` with all subdomains. Domain lists work too." },
  allow: { doc: "web-filter", text: "Allowlist: domains that are never blocked, even if a category or the list above contains them. It covers subdomains too. Domain lists work too." },
  unnamed: { doc: "web-filter#good-to-know", text: "Connections without a domain in TLS (SNI), HTTP or QUIC, such as games, calls and VPNs. Blocking them closes a way around the filter, but breaks such applications. The default is to allow them." },
} satisfies Record<string, Topic>;
