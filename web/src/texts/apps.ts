import type { Topic } from "../help";

/** Help behind the question marks of pages/apps.tsx. */
export const texts = {
  identifyApps: { doc: "apps", text: "Identifies the application of every connection (application control) for the log and the reports. Policies with an app always identify it, with or without this. It uses some processor time for new connections." },
  applicationControl: { doc: "apps", text: "Applications and categories for application control in policies. They are recognised by domain, TLS server name and protocol, on any port. Add your own for internal applications." },
  domains: { doc: "apps#your-own-apps", text: "Domains of the servers, such as `erp.example.com`, with all subdomains. An app with the name of a predefined one replaces it." },
} satisfies Record<string, Topic>;
