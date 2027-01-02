import type { Topic } from "../help";

/** Help behind the question marks of pages/company.tsx. */
export const texts = {
  tenantRestrictions: { doc: "company-accounts", text: "Lets users sign in to cloud services only with accounts of your organisation, which prevents data from moving to private accounts. The firewall adds a header to each request that names the allowed tenants, and the service refuses the others. A tenant restriction takes effect in the policies and the proxy that use it, and needs SSL inspection." },
  services: { doc: "company-accounts#services", text: "Each service has its own switch, allowed tenants and bypass. A service that is off is not restricted, and its connections are not decrypted for this." },
  service: { doc: "company-accounts#services", text: "Cloud service that understands tenant restrictions. Each can be in the list once." },
  tenants: { doc: "company-accounts#services", text: "Tenants whose accounts are allowed, in the notation of the service: a domain for Google, Microsoft and Webex, an ID for the others." },
  disabled: { doc: "company-accounts#turn-a-service-off", text: "Does not restrict this service, and keeps its settings." },
  policies: { doc: "company-accounts", text: "Policies that allow traffic, and the tenant restriction of each. The one of a policy wins over the one of the proxy." },
  bypassUsers: { doc: "company-accounts#bypass", text: "Users and groups for whom this service is not restricted, such as a partner with an own tenant. Their connections to it are not decrypted. All other services stay restricted for them." },
  bypassSources: { doc: "company-accounts#bypass", text: "Address objects, including devices, for which this service is not restricted, such as a meeting room with a shared account. Their connections to it are not decrypted. All other services stay restricted for them." },
  google: { doc: "company-accounts#services", text: "Domains of your Google Workspace, such as `example.com`. All other Google accounts, including private ones, are refused. `visitor_accounts` also allows visitor sessions. Includes YouTube, because browsers share connections between both." },
  microsoft: { doc: "company-accounts#services", text: "Tenant restrictions v1. Domains or directory IDs of your Microsoft 365 tenants. Needs Entra ID P1 or P2. Personal Microsoft accounts are refused too." },
  microsoftV2: { doc: "company-accounts#services", text: "Tenant restrictions v2, with the rules in the cross-tenant access settings of Entra ID. Enter `tenant ID:policy ID`, one for the whole organisation. Needs Entra ID P1 or P2, and cannot be on together with v1." },
  directory: { doc: "company-accounts#services", text: "Directory (tenant) ID of your own tenant, in whose sign-in log Microsoft records refused attempts." },
  chatgpt: { doc: "company-accounts#services", text: "Workspace IDs of ChatGPT Enterprise." },
  openai: { doc: "company-accounts#services", text: "Organization IDs for the OpenAI API, such as `org-abc123`." },
  claude: { doc: "company-accounts#services", text: "Organization IDs of Claude Enterprise or the Console, for the website, the apps and the API." },
  cursor: { doc: "company-accounts#services", text: "Numbers of organizations and teams in Cursor, such as `org:1001` or `team:70`, 32 at most. Needs an Enterprise plan." },
  github: { doc: "company-accounts#services", text: "IDs of enterprises with managed users, 20 at most. An owner has to enable the restriction in GitHub first. Git over SSH is not restricted, so block port 22 to GitHub if that matters." },
  slack: { doc: "company-accounts#services", text: "Workspace or organization IDs of Slack, such as `T0123ABCD`. The first one is the one that requests the restriction. Needs Business+ or Enterprise." },
  atlassian: { doc: "company-accounts#services", text: "Organization ID and ID of the policy in Atlassian Administration, as `ID:ID`. Needs Atlassian Guard Standard. Its mobile apps do not accept the certificate of the firewall." },
  notion: { doc: "company-accounts#services", text: "Workspace IDs, from **Settings › Identity** in Notion. Needs an Enterprise plan." },
  webex: { doc: "company-accounts#services", text: "Domains of the accounts that can sign in to Webex, such as `example.com`." },
  dropbox: { doc: "company-accounts#services", text: "Team IDs, from the admin console of Dropbox. Needs an Enterprise plan. Apps of Dropbox do not accept the certificate of the firewall, so this restricts the website." },
} satisfies Record<string, Topic>;
