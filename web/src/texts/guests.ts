import type { Topic } from "../help";

/** Help behind the question marks of pages/guests.tsx. */
export const texts = {
  captivePortal: { doc: "guest-wifi", text: 
      "A captive portal. Devices in the guest zones are redirected to a page of the firewall until somebody accepts the terms, enters a voucher or signs in. It works with any access point, as long as guests have a zone of their own, such as a VLAN.\n" +
      "\n" +
      "Devices are recognised by their MAC address, which can be spoofed, so this keeps order and is no strong protection.",
  },
  off: { doc: "guest-wifi", text: "No captive portal. Devices in all zones use the network as the policies allow, without seeing a page first." },
  on: { doc: "guest-wifi", text: 
      "Every new device in the guest zones sees the captive portal first. Afterwards the normal policies decide.\n" +
      "\n" +
      "Next, choose the zones and the authentication methods, and add a policy that allows the guest zone to reach the internet.\n\nNext, choose the zones and the sign-in methods. A policy from these zones to the internet is needed as well.",
  },
  zones: { doc: "guest-wifi", text: "Zones with the captive portal. Each needs a static IPv4 address on its interface, this firewall as DHCP server, and `dns` in its management access. Use a zone only for guests, as every device in it has to pass the page." },
  methods: { doc: "guest-wifi", text: 
      "How a guest gets access. Any one of the chosen methods is enough:\n" +
      "- Accept the terms with one click\n" +
      "- Enter a voucher code\n" +
      "- Sign in with the password of a local, LDAP or RADIUS user. Google and SAML cannot be used here.",
  },
  users: { doc: "guest-wifi", text: "Users and groups that may sign in on the captive portal with their password. Policies can then match these users. Needs a certificate for the page, so that passwords are encrypted." },
  hours: { doc: "guest-wifi", text: "Session lifetime in hours, after which a device sees the page again. The default is 24. Vouchers have a lifetime of their own." },
  title: { doc: "guest-wifi", text: "Heading of the captive portal page, usually the name of the network or the company. The default is `Guest Wi-Fi`." },
  welcome: { doc: "guest-wifi", text: "Optional text below the heading, such as whom to ask for a voucher. Plain text, without HTML." },
  terms: { doc: "guest-wifi", text: "Terms of use that guests accept when they connect. Each line becomes a paragraph. Empty shows no terms." },
  destination: { doc: "guest-wifi", text: "URL that the page offers after a successful sign-in, such as the website of the company. Empty offers none." },
  certificate: { doc: "guest-wifi", text: 
      "Certificate for HTTPS on the captive portal. Its first name becomes the hostname of the page, and the firewall resolves it for guests. It has to come from a public CA, as guests do not trust your own.\n" +
      "\n" +
      "Required for sign-in with a password. It also lets phones and laptops find the page through DHCP (RFC 8910). Without one, the page uses HTTP.",
  },
  allow: { doc: "guest-wifi", text: "Walled garden: address objects that guests reach before they sign in, such as your own website. A policy from the guest zone has to allow the traffic too." },
  devices: { doc: "guest-wifi", text: "Devices that skip the captive portal, such as a printer or a television that cannot show the page. Policies still apply to them." },
  count: { doc: "guest-wifi", text: "Number of voucher codes to create at once. The default is 1." },
  hours2: { doc: "guest-wifi", text: "Lifetime of a voucher in hours. It starts at the first use, not when the voucher is made. The default is 24." },
  devices2: { doc: "guest-wifi", text: "How many devices can use the same code at once. The default is 1. Use 2 or 3 for a guest with a phone and a laptop." },
  useWithinDays: { doc: "guest-wifi", text: "Days until an unused voucher expires. The default is 365." },
  description: { doc: "guest-wifi", text: "A note for you, such as `Room 12`. It is shown in the list and on the printed vouchers." },
} satisfies Record<string, Topic>;
