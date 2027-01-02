import type { Topic } from "../help";

/** Help behind the question marks of pages/company.tsx. */
export const texts = {
  tenantRestrictions: { doc: "company-accounts", text: "Lets users sign in to cloud services only with accounts of your organisation, which prevents data from moving to private accounts. It takes effect in policies with tenant restrictions, and needs TLS decryption there." },
  allowedTenants: { doc: "company-accounts", text: "Domains and tenant IDs that are allowed. A service without an entry is not restricted." },
  google: { doc: "company-accounts", text: "Domains of your Google Workspace, such as `example.com`. All other Google accounts, including private ones, are refused." },
  microsoft: { doc: "company-accounts", text: "Domains or directory IDs of your Microsoft 365 tenants. Needs Entra ID P1 or P2. Personal Microsoft accounts are refused too." },
  microsoftDirectory: { doc: "company-accounts", text: "Directory (tenant) ID of your own tenant, in whose sign-in log Microsoft records refused attempts." },
  chatgpt: { doc: "company-accounts", text: "Workspace IDs of ChatGPT Enterprise." },
  openai: { doc: "company-accounts", text: "Organization IDs for the OpenAI API, such as `org-abc123`." },
  claude: { doc: "company-accounts", text: "Organization IDs of Claude Enterprise, for the website, the apps and the API." },
  slack: { doc: "company-accounts", text: "Workspace or organization IDs of Slack, such as `T0123ABCD`. The first one is the one that requests the restriction. Needs Business+ or Enterprise." },
} satisfies Record<string, Topic>;
