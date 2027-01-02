import type { Topic } from "../help";

/** Help behind the question marks of pages/apikeys.tsx, changerequests.tsx and consent.tsx. */
export const texts = {
  role: { doc: "api-access#make-an-api-key", text: "Upper limit for the key. It never gets more rights than its user has. Empty means the role of the user." },
  days: { doc: "api-access#change-rotate-or-withdraw-a-key", text: "The key is refused with status 401 afterwards, 3650 days at most. Empty means it never expires. An alert comes a week before, and Rotate issues a new secret under the same name." },
  approval: { doc: "api-access#change-requests", text: "Commits with this key are refused with status 403. It creates change requests instead, which an operator or administrator commits or rejects. Recommended for AI agents, because logs and device names can contain injected prompts." },
  sections: { doc: "api-access#make-an-api-key", text: "Sections of the configuration that the key may change, such as policies and addresses. Read access is not limited. A key with sections has no operational rights: no service restarts, updates or user management. Empty means all sections." },
  sources: { doc: "api-access#make-an-api-key", text: "IPv4 or IPv6 addresses, CIDR networks or address objects, such as 192.168.1.20 or 10.0.20.0/24. Requests from other addresses get status 403 and raise the alert api-key. Empty means any source." },
  requestsPerMinute: { doc: "api-access#make-an-api-key", text: "Requests above this limit get status 429, 100000 at most. Empty means no limit." },
  name: { doc: "api-access#make-an-api-key", text: "Letters, digits, dots and dashes. The audit log shows it with each action." },
  user: { doc: "api-access#make-an-api-key", text: "The key acts as this user. A user of its own for each program keeps the audit log unambiguous." },
  hours: { doc: "api-access#change-rotate-or-withdraw-a-key", text: "Time to put the new secret in place, 168 hours at most. Empty or 0 means that the old secret stops working at once." },
  expires: { doc: "api-access#change-rotate-or-withdraw-a-key", text: "The key is refused with status 401 from this moment. Empty means that it never expires." },
  mcp: { doc: "api-access#ai-agents-with-mcp", text: "Model Context Protocol (MCP) 2026-07-28 over Streamable HTTP at /mcp. Clients authenticate with an API key or OAuth 2.1 with PKCE. The role and limits of the key apply to every tool. Off by default." },
  consentName: { doc: "api-access#make-an-api-key", text: "Shown under System, API, API keys, and in the audit log. The access ends when you delete it there." },
  description: { doc: "api-access#make-an-api-key", text: "Free text about the program that uses the key. It has no effect." },
  disabled: { doc: "api-access#change-rotate-or-withdraw-a-key", text: "Refuses the key with status 401 and keeps it with its limits, until you enable it again." },
  reject: { doc: "api-access#change-requests", text: "Shown to the user or program that made the change request." },
} satisfies Record<string, Topic>;
