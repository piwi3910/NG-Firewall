import type { Topic } from "../help";

/** Help behind the question marks of pages/system.tsx. */
export const texts = {
  hostname: { doc: "configuration", text: "Hostname of this firewall. It appears in the log, in notifications and in the prompt of the command line." },
  timezone: { doc: "time", text: "Time zone for schedules, time ranges and the log. Changing it does not change the clock, which always runs in UTC." },
  keyboard: { doc: "install", text: "Keyboard layout of the local console." },
  powerProfile: { doc: "hardware#power-profile", text: "- Balanced: idle cores use deep sleep states (C-states) and a lower clock. Default\n- Low latency: only C-states with an exit latency up to 2 µs, maximum clock, and no PCIe power saving (ASPM). Takes more power and makes more heat\nCompare the power draw under System, Hardware, Temperatures and fans." },
  certificate: { doc: "certificates#which-service-uses-which", text: "TLS certificate of this web interface. The default is self-signed, and browsers warn about it. Use one of a public CA or your own CA for a name that resolves to this firewall." },
  power: { doc: "troubleshooting", text: "Restarts or powers off the firewall. All traffic stops, unless a cluster takes over. Shut down before you disconnect the power. A draft without a commit is kept." },
} satisfies Record<string, Topic>;
