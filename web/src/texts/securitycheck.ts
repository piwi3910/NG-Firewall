import type { Topic } from "../help";

/** Help behind the question marks of pages/securitycheck.tsx. */
export const texts = {
  securityPosture: { doc: "security-check", text: "Audits the configuration for insecure settings, overly permissive and unused policies, and missing updates. It is read-only." },
  acceptedRisks: { doc: "security-check#accept-a-finding", text: "Findings that you accepted as a known risk. They do not affect the score." },
  finding: { doc: "security-check#accept-a-finding", text: "Identifier of the finding, as in the list above, such as `unused/old-camera`." },
  reason: { doc: "security-check#accept-a-finding", text: "Justification for accepting the risk, for other administrators and audits." },
} satisfies Record<string, Topic>;
