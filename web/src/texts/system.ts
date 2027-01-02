import type { Topic } from "../help";

/** Help behind the question marks of pages/system.tsx. */
export const texts = {
  hostname: { doc: "configuration", text: "Hostname of this firewall. It appears in the log, in notifications and in the prompt of the command line." },
  timezone: { doc: "time", text: "Time zone for schedules, time ranges and the log. Changing it does not change the clock, which always runs in UTC." },
  keyboard: { doc: "install", text: "Keyboard layout of the local console." },
  powerProfile: { doc: "hardware#power-profile", text: "- Balanced: idle cores use deep sleep states (C-states) and a lower clock. Default\n- Low latency: only C-states with an exit latency up to 2 µs, maximum clock, and no PCIe power saving (ASPM). Takes more power and makes more heat\nCompare the power draw under System, Hardware, Temperatures and fans." },
  certificate: { doc: "certificates#which-service-uses-which", text: "TLS certificate of this web interface. The default is self-signed, and browsers warn about it. Use one of a public CA or your own CA for a name that resolves to this firewall." },
  webPort: { doc: "install#port-of-the-web-interface-and-api", text:
      "TCP port of the web interface and API in all zones with `https` or `api` in their management access. The default is 4443.\n" +
      "\n" +
      "- Ports 80 and 443 stay available for published services, the SSL VPN portal and OpenVPN\n" +
      "- Port 443 redirects to this port while nothing is published on it\n" +
      "- API clients, Prometheus and the Kubernetes operator should have the port in their URL. Without it, they work until something is published on port 443",
  },
  power: { doc: "troubleshooting", text: "Restarts or powers off the firewall. All traffic stops, unless a cluster takes over. Shut down before you disconnect the power. A draft without a commit is kept." },
  url: { doc: "users", text: 
      "External URL of this web interface, such as `https://fw.example.com`. OpenID Connect and SAML providers send the browser back to it, so the redirect URIs under Authentication are made from it.\n" +
      "\n" +
      "Google and Microsoft accept only HTTPS with a real domain name, not an IP address. The name has to resolve for the browser, not on the internet.",
  },
} satisfies Record<string, Topic>;
