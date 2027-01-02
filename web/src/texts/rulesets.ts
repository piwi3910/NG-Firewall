import type { Topic } from "../help";

/** Help behind the question marks of pages/rulesets.tsx. */
export const texts = {
  timeRanges: { doc: "time-ranges", text: "Recurring or one-time windows, in the time zone of the firewall. Policies, updates, schedules, speed tests, reports, notifications and the watchdog can depend on them." },
  periods: { doc: "time-ranges", text: "Periods by weekday, by day or weekday of the month, or by date. The time range is active in each of them. If the end is before the start, it is on the next day." },
  ruleSets: { doc: "policies#rule-sets", text: "Ordered sets of policies that are shared among zone pairs. A policy with the action to jump evaluates the set at that point. If nothing in the set matches, the evaluation continues after it." },
} satisfies Record<string, Topic>;
