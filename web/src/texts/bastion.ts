import type { Topic } from "../help";

/** Help behind the question marks of pages/bastion.tsx. */
export const texts = {
  sshBastion: { doc: "ssh-bastion", text: 
      "A jump host. Users connect to the firewall with SSH, using their own account with MFA or a public key, and go on to internal servers. They never see the credentials of a server, and sessions can be recorded.\n" +
      "\n" +
      "The firewall connects to the servers itself, so policies between zones do not apply. The user list of each server decides.",
  },
  off: { doc: "ssh-bastion", text: "The bastion does not run. Nobody can connect." },
  on: { doc: "ssh-bastion", text: 
      "Users connect with SSH to the port below, such as `ssh -p 2222 ann@fw`, and choose a server from a list, or go straight to one with `ssh -p 2222 ann+nas@fw`.\n" +
      "\n" +
      "Next, choose the source zones, add servers and say who may use them. Users of LDAP and RADIUS can use their password. Users of Google or SAML need a local user with an SSH key.\n\nNext, choose the source zones, add servers and the users who may reach them. Users authenticate with their account on this firewall.",
  },
  from: { doc: "ssh-bastion", text: "Zones from which the bastion accepts connections. No policy is needed. If you include an external zone, restrict the source addresses or use public keys and MFA." },
  sources: { doc: "ssh-bastion", text: "Restricts the bastion to clients in these address objects. Empty accepts any address in the allowed source zones." },
  port: { doc: "ssh-bastion", text: "TCP port of the bastion. The default is 2222, because port 22 is the CLI of the firewall itself." },
  idleMinutes: { doc: "ssh-bastion", text: "Ends a session after this many minutes without traffic in either direction. Empty never ends an idle session." },
  recordingDays: { doc: "ssh-bastion", text: "Days until session recordings are deleted. The default is 90. They are stored on the firewall as asciicast files, which this page and `asciinema` play." },
  name: { doc: "ssh-bastion", text: "Users see this text when they choose a server from the list." },
  address: { doc: "ssh-bastion", text: "Hostname or IP address of the SSH server, reachable from the firewall." },
  port2: { doc: "ssh-bastion", text: "TCP port of the SSH server. The default is 22." },
  users: { doc: "ssh-bastion", text: "Users and groups that may connect to this server through the bastion. Empty means nobody. Somebody removed here loses open sessions within seconds." },
  login: { doc: "ssh-bastion", text: "Account on the server that the bastion signs in with, such as `root` or `deploy`. Empty uses the username of whoever connects, so that each person has their own account on the server." },
  password: { doc: "ssh-bastion", text: 
      "Password of the remote account. Users never see it.\n" +
      "\n" +
      "Better leave it empty and add the public key of the bastion to `authorized_keys` of that account. `show bastion` prints the key.",
  },
  hostKey: { doc: "ssh-bastion", text: 
      "SSH host key of the server, such as `ssh-ed25519 AAAA…`. The bastion refuses the connection if the server shows another key, which protects against a man in the middle.\n" +
      "\n" +
      "Empty trusts the key of the first connection and remembers it. After a new installation of the server, remove it from the known hosts below.",
  },
  record: { doc: "ssh-bastion", text: 
      "Records the terminal output of each session, with its timing. Keystrokes are not recorded, apart from what the terminal echoes, and neither are the contents of copied files. The log lists those by name.\n" +
      "\n" +
      "Tell the users about it, as the law may require that. Administrators can watch a session while it goes on, and play recordings later, which the audit log notes.",
  },
  portalFiles: { doc: "ssl-vpn#files", text: "Users can also browse the server on the portal and upload, download, rename and delete files, with the rights of the remote account. It uses SFTP, and the log names each file." },
  portal: { doc: "ssl-vpn#what-can-be-on-it", text: "Also publishes the server as a terminal on the SSL VPN portal, for the same users. This works while the bastion itself is off." },
  tunnel: { doc: "ssh-bastion", text: "Allows users to pass through to the server with `ssh -J ann@fw:2222 root@nas`. The SSH session is then end-to-end encrypted: they need credentials for the server themselves, and the session cannot be recorded or inspected." },
  during: { doc: "ssh-bastion#only-at-certain-times", text: "Users reach this server only during one of these time ranges. Open sessions end with it. Empty means always." },
  certificate: { doc: "ssh-bastion#ssh-certificates", text: 
      "The bastion signs in with an SSH certificate that it issues for each connection. It expires after 5 minutes, is valid for one account and carries the name of the user, so the log of the server shows who it was.\n" +
      "\n" +
      "The server has to trust the certificate authority of the bastion with `TrustedUserCAKeys` in `sshd_config`. It is shown under Connect.",
  },
  followPolicies: { doc: "ssh-bastion#follow-the-policies", text: "A session opens only if a policy allows SSH from the user's own address to this server, with the zones, users and time ranges of that policy. Otherwise only the allowed users decide, because the firewall itself connects to the server." },
  approval: { doc: "ssh-bastion#approve-each-session", text: "Each session waits until another administrator approves it, for that session or for some time. Requests are on this page. A notification rule for `ssh-request` tells administrators about them." },
  pending: { doc: "ssh-bastion#approve-each-session", text: "Users who wait for a session. This session approves only the one that waits. With a time, the user can come back during it, and open sessions end with it. A request ends after 15 minutes." },
  disabled: { doc: "turning-off", text: "Refuses connections to this server without deleting its settings. Open sessions end within seconds." },
} satisfies Record<string, Topic>;
