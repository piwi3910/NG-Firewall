import type { Topic } from "../help";

/** Help behind the question marks of pages/webfirewall.tsx. */
export const texts = {
  name: { doc: "web-firewall", text: "Name of the exception, for you and the log. Letters, digits, dashes and underscores." },
  rule: { doc: "web-firewall", text: "ID of the OWASP Core Rule Set rule to skip, as the log shows it, such as `942100` for SQL injection with libinjection. Empty skips every rule, so then set a field or a path." },
  field: { doc: "web-firewall", text: "Name of the parameter, cookie or header that is not inspected, such as `content`. Empty applies the exception to the whole request." },
  path: { doc: "web-firewall", text: "Path prefix to which the exception is limited, such as `/admin`. Empty means all paths. The more of rule, field and path you set, the smaller the gap in the protection." },
  wafProfiles: { doc: "web-firewall", text: 
      "Web application firewall: inspects HTTP requests to your websites for attacks such as SQL injection, cross-site scripting, path traversal and Log4Shell. It uses the OWASP Coraza engine with the OWASP Core Rule Set.\n" +
      "\n" +
      "A policy with a reverse proxy turns it on and can use a profile. Responses, WebSocket traffic and request bodies beyond the first megabyte are not inspected. It does not replace updates of the application.",
  },
  level: { doc: "web-firewall", text: 
      "Paranoia level of the OWASP Core Rule Set, 1 to 4. The default is 1, with few false positives. Each level adds stricter rules, which find more attacks and also match more legitimate requests.\n" +
      "\n" +
      "Raise it in Detect mode first, and add exceptions before you change to Prevent.",
  },
  apps: { doc: "web-firewall", text: "Ready-made exclusions for known applications, such as Nextcloud and WordPress, whose normal requests would match rules. Choose only the applications that really run there." },
  exceptions: { doc: "web-firewall", text: "Rule exclusions for legitimate requests that were detected as an attack (false positives). Allow, next to a finding on this page, creates one with the rule, field and path filled in." },
  wafMode: { doc: "web-firewall", text: 
      "Mode for each website:\n" +
      "- Detect writes findings to the log and lets the request pass\n" +
      "- Prevent rejects the request with an error page that shows a reference for the log\n" +
      "\n" +
      "Start with Detect. If no legitimate requests show up below after some days, change to Prevent.",
  },
  onFailure: { doc: "web-firewall", text: 
      "Behaviour while the inspection engine starts or is unavailable.\n" +
      "\n" +
      "Fail open lets requests pass without inspection, so websites stay reachable. This is the default. Fail closed answers them with an error, so nothing gets past the WAF.",
  },
} satisfies Record<string, Topic>;
