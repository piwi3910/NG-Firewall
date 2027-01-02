import type { Topic } from "../help";

/** Help behind the question marks of pages/access.tsx. */
export const texts = {
  users: { doc: "users", text: 
      "Local accounts for administrators, VPN and SSH bastion users, portal users and API clients, plus accounts that only identify somebody in a policy.\n" +
      "\n" +
      "A user gets access to the firewall itself through the admin role. Access from elsewhere, such as a VPN, comes from Remote access. Users of an external identity provider (LDAP, RADIUS, OIDC, SAML) need an entry here only if they get rights of their own.",
  },
  name: { doc: "users", text: 
      "Login name. Letters, digits, dots, dashes, underscores and @ are allowed.\n" +
      "\n" +
      "CLI access over SSH and on the console only works for names with letters, digits, dashes and underscores that Linux does not use itself. For LDAP and RADIUS, the name has to match the one in the directory.",
  },
  role: { doc: "users", text: 
      "What the user may do in the web interface, the CLI and the API:\n" +
      "- `admin`: full access\n" +
      "- `operator`: read and write, except users, authentication and the SSH bastion\n" +
      "- `viewer`: read-only\n" +
      "- `updater`: changes members of dynamic address objects and reports the state of Kubernetes clusters, nothing else\n" +
      "- `metrics`: reads metrics only\n" +
      "\n" +
      "Without a role the user cannot administer the firewall, but can still use a VPN, the portal or the bastion and match policies. One local administrator with a password always has to exist.",
  },
  access: { doc: "ssl-vpn#who-may-use-what", text: 
      "Limits which remote access services the user may use at all: the SSL VPN portal, remote access VPNs, the SSH bastion, and published services with pre-authentication. `none` refuses all of them.\n" +
      "\n" +
      "Empty sets no limit here. The user lists of the services then decide, which they do in addition in any case. A member of several groups gets what any of the groups allows.",
  },
  password: { doc: "users", text: 
      "Local password, at least 10 characters. It is stored as a hash and never shown again.\n" +
      "\n" +
      "Leave it empty for a user who signs in only through an identity provider, or who only appears in policies.",
  },
  email: { doc: "users", text: "Links this entry to the account at an external identity provider such as Google Workspace or Microsoft 365. At sign-in, the verified email address of the provider is compared with this one, and the user gets the role and rights from here." },
  sshKeys: { doc: "ssh-bastion", text: 
      "OpenSSH public keys for the CLI over SSH and for the SSH bastion, one entry for each key, such as `ssh-ed25519 AAAA… ann@laptop`. CLI access also needs an admin role.\n" +
      "\n" +
      "With MFA enabled, the one-time code is asked after the key. Remove a key to revoke it at the next connection.",
  },
  name2: { doc: "users", text: 
      "Date and time when the account expires, for example for a contractor or a guest. From then on every sign-in is refused, and connections that policies allow for this user end within seconds. The entry itself stays.\n" +
      "\n" +
      "Empty means that the account does not expire.",
  },
  disabled: { doc: "turning-off", text: "Locks the account without deleting it. Sign-in, VPN, bastion and portal are refused, and policies no longer match the user. Open sessions end within seconds." },
  members: { doc: "users", text: "Local users in this group. Users of an external identity provider become members through External groups or through the default group of the provider, so they need not be listed." },
  external: { doc: "users", text: 
      "Groups of the identity provider whose members belong to this group too. Enter the names as the provider sends them in the groups claim or the directory. Microsoft 365 sends object IDs, such as `3f2504e0-4f89-11d3-9a0c-0305e82c3301`.\n" +
      "\n" +
      "Somebody removed from the group at the provider keeps the rights until the session ends.",
  },
  admit: { doc: "wifi-accounts", text: 
      "MAC authentication bypass: the RADIUS server accepts the device by its MAC address when an access point or switch asks for it. For printers, cameras and other devices without an 802.1X supplicant.\n" +
      "\n" +
      "MAC addresses can be spoofed, so assign a separate VLAN with limited policies.",
  },
  vlan: { doc: "wifi-accounts", text: 
      "VLAN ID that the RADIUS server returns for this device (Tunnel-Private-Group-ID), 1 to 4094. The access point or switch must support dynamic VLAN assignment and carry that VLAN.\n" +
      "\n" +
      "Empty keeps the VLAN of the SSID or switch port.",
  },
  onFirewallNamedDevicesDevices: { doc: "devices", text: 
      "Devices with a name, and optionally an owner. Policies, address objects, limits and DNS groups can use the name, and a policy for a user matches the devices of that user.\n" +
      "\n" +
      "Identification relies on MAC and IP addresses, which can be spoofed. It is no proof of identity. For that, use 802.1X, a VPN or pre-authentication.",
  },
  name3: { text: "A label for this key, such as the computer it belongs to. It has no effect on authentication." },
  name4: { text: "Name of the device object in policies, logs and reports. Letters, digits, dashes and underscores." },
  user: { doc: "users", text: "Owner of the device. Policies with this user as a source then match all traffic of the device, also while the user is not signed in anywhere. Without an owner, the device matches policies only by its own name or type." },
  macs: { doc: "devices", text: 
      "One or more MAC addresses, such as the wired and the wireless adapter of a laptop. This is the preferred way to identify a device, because it survives a new DHCP lease and covers IPv6.\n" +
      "\n" +
      "Phones and recent operating systems use a random MAC address for each network. Enter the one shown for this network, or turn that option off for the SSID on the device.",
  },
  addresses: { doc: "devices", text: "Static IP addresses of the device. Only needed when the firewall cannot see the MAC address, for example because the device is behind another router or a VPN." },
  name5: { text: "Internal name of this provider. It is part of the redirect URI, so changing it later means changing the URI at the provider too. Letters, digits, dashes and underscores." },
  label: { doc: "users", text: "Text on the button of the sign-in page, such as `Google` or `Company account`. Empty shows the name." },
  type: { doc: "users", text: 
      "Protocol of the identity provider:\n" +
      "- OpenID Connect: Google, Microsoft Entra ID, Okta, Keycloak, Authentik and others\n" +
      "- SAML 2.0: services without OpenID Connect\n" +
      "- LDAP or Active Directory: users type their directory password on the sign-in page of the firewall\n" +
      "- RADIUS: the same, checked by a RADIUS server",
  },
  issuer: { doc: "users", text: 
      "Issuer URL of the OpenID Connect provider. The firewall reads the endpoints and signing keys from `/.well-known/openid-configuration` below it. Examples: `https://accounts.google.com`, or `https://login.microsoftonline.com/<tenant ID>/v2.0`.\n" +
      "\n" +
      "For Microsoft, use the tenant ID of your own directory. Multi-tenant addresses with `common` are refused, as they would accept every Microsoft account.",
  },
  clientId: { doc: "users", text: "Identifier of the application (OAuth 2.0 client) that you register at the provider. Microsoft calls it Application (client) ID. Register a client of the type web application, with the redirect URI that this page shows." },
  clientSecret: { doc: "users", text: "Secret of the same OAuth 2.0 client. It is stored in the configuration and not shown again. Secrets of Microsoft Entra ID expire, so note the date and replace it in time." },
  metadataUrl: { doc: "users", text: 
      "URL of the SAML metadata XML of the identity provider. The firewall reads the entity ID, the SSO URL and the signing certificate from it, and follows changes.\n" +
      "\n" +
      "If the provider publishes no metadata, leave it empty and enter those three values by hand.",
  },
  entityId: { doc: "users", text: "Entity ID (issuer) of the SAML identity provider, exactly as in its configuration. Only needed without a metadata URL." },
  ssoUrl: { doc: "users", text: "Single sign-on URL of the SAML identity provider, where the browser is sent to sign in. Only needed without a metadata URL." },
  server: { doc: "users", text: 
      "LDAP: a URL with `ldaps://` (port 636) or `ldap://` (port 389, which switches to TLS with StartTLS). Connections without TLS are refused. Example: `ldaps://dc1.example.com`.\n" +
      "\n" +
      "RADIUS: host name or IP address, with a port if it is not 1812. The server has to send a Message-Authenticator, because answers without one can be forged (CVE-2024-3596).",
  },
  radiusServers: { doc: "wifi-accounts#a-remote-radius-server", text: "Remote RADIUS servers that check the passwords, in failover order. Empty means the default remote servers of the firewall, which are chosen under 802.1X accounts.\n\nThe built-in RADIUS server is no option here: its accounts are only for joining networks. Users of this firewall sign in with their own password without any of this." },
  secret: { doc: "users", text: "Shared secret between this firewall and the RADIUS server. Enter the same value for the firewall as a client on that server. Use a long random value, as it protects the passwords on the way." },
  baseDn: { doc: "users", text: "Base DN of the search for users, such as `dc=example,dc=com` or `ou=staff,dc=example,dc=com`. Only accounts below it can sign in. The search includes all levels below." },
  bindUser: { doc: "users", text: "Account that the firewall uses to search the directory, as a DN or, with Active Directory, a user principal name such as `firewall@example.com`. Read access is enough, so do not use an administrator." },
  bindPassword: { doc: "users", text: "Password of the bind account. It is stored in the configuration and not shown again. Choose an account whose password does not expire, or sign-in stops working." },
  userAttribute: { doc: "users", text: "LDAP attribute that holds the login name. Empty uses `sAMAccountName` for Active Directory and `uid` for other directories. Use `userPrincipalName` or `mail` if people sign in with an email address." },
  certificate: { doc: "users", text: 
      "Certificate in PEM format.\n" +
      "\n" +
      "SAML: the signing certificate of the identity provider. LDAP: the CA certificate, only needed if an internal CA issued the certificate of the server.",
  },
  domains: { doc: "users", text: 
      "Accepts only accounts with an email address in these domains, such as `example.com`. All others are refused, even with a valid account at the provider.\n" +
      "\n" +
      "Set it with Google or when the directory has guests and a default group is chosen. Empty accepts any domain.",
  },
  defaultGroup: { doc: "users", text: 
      "Group that everyone accepted by this provider joins, so that no local user is needed for each person. Combine it with Allowed email domains for a provider with public accounts.\n" +
      "\n" +
      "Without a group, only people with a local user of the same email address or name, or with a mapped external group, can sign in.",
  },
  groupsClaim: { doc: "users", text: "Name of the claim or SAML attribute that holds the groups. The default is `groups`. Google sends no groups. For Microsoft Entra ID, add the groups claim under Token configuration." },
  trustEmail: { doc: "users", text: "Accepts an email address that the provider does not mark as verified (`email_verified`). Use it only for a provider of your own where users cannot set their own address. Otherwise somebody could enter the address of an administrator and sign in as them." },
  disabled2: { doc: "turning-off", text: "Hides this provider from the sign-in page and refuses its users, without deleting its settings." },
  authentication: { doc: "users", text: 
      "How administrators, portal users and visitors with pre-authentication are authenticated: local passwords with MFA, or external identity providers.\n" +
      "\n" +
      "One local administrator with a password always stays, so that you can sign in while a provider is down. Root can reset it on the console.",
  },
  requireTwoFactor: { doc: "users", text: 
      "Every user with a local password needs a TOTP code as well. Users without one set up an authenticator app at their next sign-in to the web interface.\n" +
      "\n" +
      "It does not apply to users of external identity providers, which enforce MFA themselves.",
  },
  identifyDevices: { doc: "users", text: 
      "User-ID: while somebody is signed in to the web interface, the source IP address of the session counts as theirs, and policies for that user match its traffic. The mapping ends at sign-out or when the session expires.\n" +
      "\n" +
      "Do not use it where several people share an IP address, such as behind NAT or on a terminal server.",
  },
  sessionHours: { doc: "users", text: 
      "How long a sign-in stays valid, in hours. The default is 12. It applies to the web interface, the portal and pre-authentication.\n" +
      "\n" +
      "Somebody removed at an external identity provider stays signed in until then, so a shorter time revokes access sooner.",
  },
  url: { doc: "users", text: 
      "External URL of this web interface, such as `https://fw.example.com`. OpenID Connect and SAML providers send the browser back to it, so the redirect URIs on this page are made from it.\n" +
      "\n" +
      "Google and Microsoft accept only HTTPS with a real domain name, not an IP address. The name has to resolve for the browser, not on the internet.",
  },
  visitorHost: { doc: "visitor-sign-in#one-sign-in-for-all-servers", text: 
      "Hostname of a shared sign-in page for published services, such as `login.example.com`. One sign-in then gives single sign-on to all services the visitor may use, and a provider needs only one redirect URI.\n" +
      "\n" +
      "The name has to resolve to the same address as the services, and be in the certificate of a policy with pre-authentication on port 443. Empty means that visitors sign in at each hostname separately.",
  },
  auditLog: { doc: "monitoring#who-changed-what", text: "Every sign-in, failed sign-in and administrative change, with time, user, source address and what changed. Newest entries first. Entries cannot be edited or deleted here. To keep them elsewhere, send them to a log server under Telemetry." },
} satisfies Record<string, Topic>;
