import type { Topic } from "../help";

/** Help behind the question marks of pages/portal.tsx. */
export const texts = {
  sslVpn: { doc: "ssl-vpn", text: 
      "A clientless SSL VPN: users sign in at a portal in the browser and open internal websites, SSH terminals, files and the screens of computers (RDP and VNC) there, without a VPN client. They get no route into the network, only the apps published for them.\n" +
      "\n" +
      "The firewall connects to the servers itself, so policies between zones do not apply. The user list of each app decides.",
  },
  off: { doc: "ssl-vpn", text: "The portal does not run and uses no memory. Nobody can connect." },
  on: { doc: "ssl-vpn", text: 
      "Users sign in at the portal hostname and see only their own apps. While the portal is on, users without an admin role can no longer sign in to this web interface.\n" +
      "\n" +
      "Next, enter the hostname, choose a certificate and the source zones, and add apps. Which services a user or group may use at all is set under Remote access of that user or group.\n\nNext, set the hostname, certificate and zones, and add applications. The remote access rights of users and groups decide who may use the portal.",
  },
  hostName: { doc: "ssl-vpn", text: "FQDN of the portal, such as `vpn.example.com`. It has to resolve to this firewall. So do the names of its websites, which is easiest with a wildcard record for `*.vpn.example.com`." },
  certificate: { doc: "ssl-vpn", text: "Certificate for HTTPS. It has to cover the portal hostname and the hostnames of all websites on it. One with `vpn.example.com` and `*.vpn.example.com` fits all. A wildcard from Let's Encrypt needs the DNS-01 challenge." },
  from: { doc: "ssl-vpn", text: "Zones from which the portal can be reached, such as `outside`. The firewall opens the port itself, so no policy is needed." },
  title: { doc: "ssl-vpn", text: "Heading that users see on the portal, such as the name of the company. Empty shows the hostname." },
  sources: { doc: "ssl-vpn", text: "Restricts the portal to clients in these address objects, for example a country or the addresses of a partner. Empty accepts any address in the allowed source zones." },
  port: { doc: "ssl-vpn", text: "TCP port of the portal. The default is 443, which can be shared with published websites, because the hostname (SNI) tells them apart." },
  withoutTwoFactor: { doc: "ssl-vpn#signing-in", text: 
      "Lets users in with a password alone. Not recommended for a portal that is reachable from the internet.\n" +
      "\n" +
      "By default MFA is required, and users without it set up an authenticator app (TOTP) at the first sign-in. External providers such as Google and Microsoft enforce MFA themselves.",
  },
  label: { doc: "ssl-vpn", text: "Name of the app as users see it on the portal, such as `Files`. Empty shows the internal name." },
  name: { doc: "ssl-vpn", text: "Users see this text below the label on the portal." },
  kind: { doc: "ssl-vpn#what-can-be-on-it", text: 
      "What the app opens:\n" +
      "- Website: an internal web server, proxied under a hostname of its own\n" +
      "- RDP: the screen of a Windows computer, or of Linux with xrdp, shown in the browser\n" +
      "- VNC: the screen of a computer, shown in the browser\n" +
      "\n" +
      "Terminals and files are in the list SSH sessions on the same page.",
  },
  address: { doc: "ssl-vpn", text: "Hostname or IP address of the internal server. The firewall connects to it. Addresses of the firewall itself are refused, also when the name resolves to one later." },
  port2: { doc: "ssl-vpn", text: "TCP port of the server. The default is 80 for HTTP, 443 for HTTPS, 3389 for RDP and 5900 for VNC." },
  users: { doc: "ssl-vpn#who-may-use-what", text: "Users and groups that see and open this app. Empty means nobody, so a new app is not visible by accident. The user also needs `portal` under Remote access, if that is set." },
  serverTls: { doc: "ssl-vpn", text: 
      "How the firewall connects to the server: HTTP, or HTTPS with or without checking the certificate. Traffic between browser and firewall is always encrypted.\n" +
      "\n" +
      "Skip the check only for a server with a self-signed certificate on a network that you trust.",
  },
  hostName2: { doc: "ssl-vpn", text: 
      "Hostname of this website on the portal, such as `nas.vpn.example.com`. Each website has its own, so that one cannot read the cookies of another. It has to resolve to the firewall and be covered by the certificate.\n" +
      "\n" +
      "Empty uses the name of the app in front of the portal hostname.",
  },
  path: { doc: "ssl-vpn", text: "Path that opens first, such as `/login`. The default is `/`. It is a start page, not a restriction: other paths of the website can be opened too." },
  files: { doc: "ssl-vpn#remote-desktop", text: "Shows buttons to copy files in both directions, through the clipboard of the remote computer. The browser does this, so the firewall does not log the names of these files. For a strict ban on copying, also turn off clipboard and drive redirection on the computer itself." },
  withoutNla: { doc: "ssl-vpn#remote-desktop", text: 
      "Also connects to computers that offer TLS but no Network Level Authentication, such as xrdp on Linux. By default the connection is refused.\n" +
      "\n" +
      "With NLA, a computer proves that it knows the account before it gets anything to use. Without it, another computer that takes over the address could collect passwords.",
  },
  ssh: { doc: "ssl-vpn#ssh-sessions", text: "The servers of the SSH bastion. Switch on **Published** for those that the portal offers as a terminal in the browser. Only the users of a server see it. Recording, approval and time ranges of the server apply here too. The SSH bastion itself can stay off." },
  sites: { doc: "ssl-vpn#what-can-be-on-it", text: "Websites that a policy publishes with pre-authentication. Switch on **Published** to also show them on the portal, to the users of the policy. Visitors then sign in there." },
  disabled: { doc: "turning-off", text: "Removes the app from the portal without deleting its settings. Open sessions end." },
} satisfies Record<string, Topic>;
