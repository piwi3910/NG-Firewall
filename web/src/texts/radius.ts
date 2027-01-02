import type { Topic } from "../help";

/** Help behind the question marks of pages/radius.tsx. */
export const texts = {
  n8021xAccounts: { doc: "wifi-accounts", text: 
      "A RADIUS server for WPA2/WPA3-Enterprise and 802.1X on switch ports. Each person has an own username and password, which can be revoked without changing it for anybody else, and policies can follow the user.\n" +
      "\n" +
      "It listens on UDP 1812 (authentication) and 1813 (accounting). Clients use PEAP with MSCHAPv2, or EAP-TTLS.",
  },
  off: { doc: "wifi-accounts", text: "The built-in RADIUS server does not run. Access points and switches get no answer, so nobody can join a network that depends on it." },
  on: { doc: "wifi-accounts", text: 
      "The RADIUS server answers the access points and switches listed below, and no others.\n" +
      "\n" +
      "Features of this firewall use it too, such as a Wi-Fi network with WPA2/WPA3-Enterprise.\n\nNext, choose the zone of the access points, add each access point or switch as a RADIUS client with a shared secret, and create the accounts.",
  },
  remote: { doc: "wifi-accounts#a-remote-radius-server", text:
      "Wi-Fi networks of this firewall with WPA2/WPA3-Enterprise, and RADIUS as an identity provider under Authentication, use the remote servers chosen below. Each can have an exception of its own.\n" +
      "\n" +
      "The built-in server only runs when a Wi-Fi network still uses it. Other access points and switches that send their requests to this firewall get no answer: enter the remote server there.",
  },
  servers: { doc: "wifi-accounts#a-remote-radius-server", text: "Servers that features use by default, in failover order. The next one is asked when one does not answer. A server that refuses a user is not followed by the next one." },
  enabled: { doc: "wifi-accounts#a-remote-radius-server", text: "Keeps the built-in RADIUS server running for the access points and switches listed below, while features of this firewall use the remote servers." },
  remoteServers: { doc: "wifi-accounts#a-remote-radius-server", text: "RADIUS servers on other machines, such as FreeRADIUS, Microsoft NPS or Cisco ISE. They are only used when they are the default or chosen in a feature. Only administrators can change them, because they decide who signs in." },
  serverAddress: { doc: "wifi-accounts#a-remote-radius-server", text: "Host name or IP address of the RADIUS server. Wi-Fi networks need an IP address. With TLS, the certificate of the server must contain what you enter here." },
  transport: { doc: "wifi-accounts#a-remote-radius-server", text:
      "- UDP: RADIUS as most servers speak it (RFC 2865). Only the password is hidden, with MD5, so use it only on a trusted network or through a VPN\n" +
      "- TLS (RadSec): encrypts everything (RFC 6614). For signing in users. Wi-Fi networks of this firewall cannot use it",
  },
  port: { doc: "wifi-accounts#a-remote-radius-server", text: "Authentication port. The default is 1812 for UDP and 2083 for TLS. Old servers use 1645." },
  serverSecret: { doc: "wifi-accounts#a-remote-radius-server", text: "Shared secret, the same as for this firewall as a client on the server, 1 to 128 characters without spaces. Use a long random value. With TLS, empty means `radsec`, as the RFC says." },
  serverCertificate: { doc: "wifi-accounts#a-remote-radius-server", text: "CA certificate in PEM format that signed the certificate of the server. Empty means the public CAs." },
  clientCertificate: { doc: "wifi-accounts#a-remote-radius-server", text: "Certificate that the firewall presents to the server (mutual TLS). Most RadSec servers require one." },
  timeout: { doc: "wifi-accounts#a-remote-radius-server", text: "Seconds to wait for an answer at sign-in before the next server is asked, 1 to 10. The default is 5. A server that did not answer is asked last for a minute. All servers together get 20 seconds. A Wi-Fi network moves on after about 45 seconds and stays with the server that answers." },
  accounting: { doc: "wifi-accounts#a-remote-radius-server", text: "Sends accounting records (start, interim and stop) of the Wi-Fi networks that use this server." },
  accountingPort: { doc: "wifi-accounts#a-remote-radius-server", text: "Accounting port. The default is 1813. Old servers use 1646." },
  test: { doc: "wifi-accounts#a-remote-radius-server", text: "Sends an Access-Request to this server, also before a commit. Without a username it uses a random one: if the server refuses it, the address and the secret are right.\n\nThe password is not saved." },
  testName: { doc: "wifi-accounts#a-remote-radius-server", text: "Username to test with. Leave it empty to check only the address and the secret." },
  testPassword: { doc: "wifi-accounts#a-remote-radius-server", text: "Password of this user. The firewall sends it with PAP, as it does when somebody signs in." },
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
