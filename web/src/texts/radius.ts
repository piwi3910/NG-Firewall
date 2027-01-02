import type { Topic } from "../help";

/** Help behind the question marks of pages/radius.tsx. */
export const texts = {
  n8021xAccounts: { doc: "wifi-accounts", text: 
      "A RADIUS server for WPA2/WPA3-Enterprise and 802.1X on switch ports. Each person has an own username and password, which can be revoked without changing it for anybody else, and policies can follow the user.\n" +
      "\n" +
      "It listens on UDP 1812 (authentication) and 1813 (accounting). Clients use PEAP with MSCHAPv2, or EAP-TTLS.",
  },
  off: { doc: "wifi-accounts", text: "The RADIUS server does not run. Access points and switches get no answer, so nobody can join a network that depends on it." },
  on: { doc: "wifi-accounts", text: 
      "The RADIUS server answers the access points and switches listed below, and no others.\n" +
      "\n" +
      "Next, choose the zone of the access points, add each of them with a shared secret, and add an account for each person.\n\nNext, choose the zone of the access points, add each access point or switch as a RADIUS client with a shared secret, and create the accounts.",
  },
  from: { doc: "wifi-accounts", text: "Zones from which RADIUS requests are accepted, usually the management network of the access points and switches. No policy is needed. Requests from other zones are dropped, so leave out guest and client networks." },
  certificate: { doc: "wifi-accounts", text: 
      "Server certificate for PEAP and EAP-TTLS. Clients should verify it before they send a password, or a rogue access point can steal credentials.\n" +
      "\n" +
      "By default the firewall uses a certificate of its own CA for `radius.ngfw.internal`. Install that CA on the clients (`show vpn-certificate` prints it), or choose a certificate that they already trust.",
  },
  address: { doc: "wifi-accounts", text: "Source IP address of the RADIUS client (NAS), or a subnet with several, such as `192.168.1.0/28`. Where a controller manages the access points, usually each access point still sends the requests itself." },
  secret: { doc: "wifi-accounts", text: "RADIUS shared secret. Enter the same value on the access point, switch or controller. Use a long random value, different for each client. It is not shown again after saving." },
  name: { doc: "wifi-accounts", text: "Username to join the network with (EAP identity). Letters, digits, dots, dashes, underscores and @. It need not be the same as the user of the firewall." },
  password: { doc: "wifi-accounts", text: 
      "Network password for this account only. Do not reuse the one of the firewall user: MSCHAPv2 needs it in the configuration in a readable form, and it is saved on each client.\n" +
      "\n" +
      "It is not shown again after saving. Set a new one if it is lost.",
  },
  user: { doc: "wifi-accounts", text: "Firewall user that this account belongs to. Policies for that user then match every device that joined with the account, on networks that the firewall routes. Without a user, only policies for the zone or device apply." },
  vlan: { doc: "wifi-accounts", text: "VLAN ID that is returned for this account (dynamic VLAN assignment), 1 to 4094. The access points and switches have to support it and carry the VLAN. Empty keeps the VLAN of the SSID or switch port." },
  disabled: { doc: "turning-off", text: "Refuses this account without deleting it. Devices that are connected already lose the policies of the user at once, and the network itself at the next re-authentication, which is asked every hour." },
  accounts: { doc: "wifi-accounts", text: "Network accounts for 802.1X. One account can be used on several devices at once. To end access for one person, disable or delete the account." },
} satisfies Record<string, Topic>;
