import type { Topic } from "../help";

/** Help behind the question marks of pages/securitycheck.tsx. */
export const texts = {
  securityPosture: { doc: "security-check", text: "Audits the configuration for insecure settings, overly permissive and unused policies, and missing updates. It is read-only." },
  trafficRecommendations: { doc: "reports#suggestions", text: "Recommendations from the recorded traffic in the chosen time: unused and too wide policies, traffic that is denied again and again, risky applications, devices with their own DNS servers, new devices, and traffic that is not inspected. They do not affect the score. Traffic reporting has to be on." },
  acceptedRisks: { doc: "security-check#accept-a-finding", text: "Findings that you accepted as a known risk. They do not affect the score." },
  finding: { doc: "security-check#accept-a-finding", text: "Identifier of the finding, as in the list above, such as `unused/old-camera`." },
  reason: { doc: "security-check#accept-a-finding", text: "Justification for accepting the risk, for other administrators and audits." },
} satisfies Record<string, Topic>;
