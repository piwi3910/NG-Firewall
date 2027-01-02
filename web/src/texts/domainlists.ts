import type { Topic } from "../help";

/** Help behind the question marks of pages/domainlists.tsx. */
export const texts = {
  domainLists: { doc: "domain-lists", text: "Named lists of domains for web filters, the proxy, DNS filtering, SSL inspection and malware scanning. Fields for domains take a list next to typed domains." },
  domains: { doc: "domain-lists#your-own-domain-lists", text: "Domains such as `example.com`, each with all its subdomains. You can paste several at once." },
  members: { doc: "domain-lists#your-own-domain-lists", text: "Other domain lists that this one includes. Later changes to them count here too." },
} satisfies Record<string, Topic>;
