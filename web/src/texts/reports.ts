import type { Topic } from "../help";

/** Help behind the question marks of pages/reports.tsx. */
export const texts = {
  off: { doc: "reports", text: "Only connections of policies with logging are recorded. Existing data stays until it reaches the retention period." },
  on: { doc: "reports#turn-it-on", text: "Counts every connection by website, app, device, user, country and policy, and logs all of them.\n\nAll data stays on this firewall. It stores totals and not single connections, and never content. In many countries you have to inform the users of the network." },
  keepDays: { doc: "reports", text: "Retention period in days. The default is 90. The size on disk is limited as well, so very busy networks may keep less." },
  noSites: { doc: "reports", text: "Privacy option: does not record domains and server names, neither in reports nor in the log. Apps, devices and policies are still counted." },
  email: { doc: "reports#get-it-by-email", text: "Email channel from the page Notifications. The report goes to the recipients of that channel." },
  every: { doc: "reports#get-it-by-email", text: "Interval of the report. The default is weekly, on Monday." },
  every2: { doc: "reports#get-it-by-email", text: "Period that the report covers. The default is the last week." },
  during: { doc: "time-ranges", text: "Sends the report each time one of these time ranges begins, such as on every first Monday, in place of an interval." },
} satisfies Record<string, Topic>;
