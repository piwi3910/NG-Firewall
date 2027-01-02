import type { Topic } from "../help";

/** Help behind the question marks of pages/phones.tsx. */
export const texts = {
  mobileClients: { doc: "vpn#phones-and-laptops", text: "Provisions WireGuard clients with a QR code or a configuration file. A new client is active at once, without a commit." },
  name: { doc: "vpn#phones-and-laptops", text: "Name of the client, such as `anna-phone`. Letters, digits, dashes and underscores. It appears in the status and the log." },
  who: { doc: "vpn#phones-and-laptops", text: "A client of a user has the rights of that user. One of a guest expires and has limited access." },
  days: { doc: "vpn#phones-and-laptops", text: "Validity of the guest client. It is refused afterwards. The end can be changed later." },
  reach: { doc: "vpn#phones-and-laptops", text: "Networks that the guest may reach, as far as the policies from the VPN zone allow them." },
  user: { doc: "users", text: "Local user who owns the client. Policies can match the user, and disabling the user ends the access." },
  address: { doc: "vpn#phones-and-laptops", text: "Public FQDN or IP address of this firewall, such as `vpn.example.com`. It becomes the endpoint in the configuration of the client. Use dynamic DNS if the address changes." },
} satisfies Record<string, Topic>;
