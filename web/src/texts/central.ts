import type { Topic } from "../help";

/** Help behind the question marks of pages/central.tsx. */
export const texts = {
  centralManagement: { doc: "central-management", text: "Manages several firewalls and clusters from one server: status, shared configuration and remote administration. Managed firewalls keep working if the server cannot be reached." },
  addresses: { doc: "central-management", text: "Hostnames or IP addresses at which managed firewalls reach this server, such as `central.example.com`. Several are tried in turn. The TCP port is 8444 unless you add another." },
  serverRole: { doc: "central-management", text: "Maximum role of administrators of the server on this firewall. The default is admin. With a lower one, the server cannot change groups, sign-in, the SSH bastion, the assistant or backups either. It is a local setting that the server cannot raise." },
  name: { doc: "central-management", text: "Name of the shared configuration. Letters, digits, dashes and underscores." },
  description: { text: "Free text. It has no effect." },
  all: { doc: "central-management", text: "Applies to all managed firewalls, including those that join later." },
  firewalls: { doc: "central-management", text: "Managed firewalls to which this configuration applies." },
  onConflict: { doc: "central-management", text: 
      "- Central wins: the settings cannot be changed on the firewall, and shared policies come before local ones. This is the default\n" +
      "- Local wins: the settings are only defaults, and shared policies come after local ones",
  },
  disabled: { doc: "turning-off", text: "Withdraws the configuration from the firewalls without deleting it." },
  port: { doc: "central-management", text: "TCP port of the server, 1 to 65535. The default is 8444. The zone of the managed firewalls needs `central` in its management access." },
  off: { doc: "central-management", text: "Stops this server role. Managed firewalls keep their current configuration, including the shared part." },
} satisfies Record<string, Topic>;
