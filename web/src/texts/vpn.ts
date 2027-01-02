import type { Topic } from "../help";

/** Help behind the question marks of pages/vpn.tsx. */
export const texts = {
  vpnServers: { doc: "vpn", text: "Remote access and site-to-site VPNs in which the other side connects to this firewall: phones, laptops and branch firewalls. WireGuard, IPsec with IKEv2 and OpenVPN are supported. Tailscale, Headscale, ZeroTier, Cloudflare Tunnel, Pangolin and ngrok are interface types under Network › Interfaces." },
  vpnClients: { doc: "vpn#connect-to-a-vpn-provider", text: "VPNs in which this firewall dials out: to another firewall, to the server of a company, or to a commercial VPN provider. WireGuard, IPsec with IKEv2 and OpenVPN are supported. Tailscale, Headscale, ZeroTier, Cloudflare Tunnel, Pangolin and ngrok are interface types under Network › Interfaces." },
  name: { doc: "vpn", text: "Name of the tunnel interface, such as `vpn0`. Up to 15 letters, digits and dashes. Policies, routes and the routing table use it." },
  zone: { doc: "policies#zones", text: "Zone of the tunnel interface. Policies from and to this zone control the traffic in the tunnel. Choose an existing zone, or type a new name to create one. A separate zone for each purpose keeps the policies simple." },
  addresses: { doc: "vpn#phones-and-laptops", text: "IP address of this firewall inside the WireGuard tunnel, with the prefix length, such as `10.8.0.1/24`. Clients get their addresses from the same network, so it must not overlap with a network at either side. Add an IPv6 address for dual stack." },
  addresses2: { doc: "vpn#connect-to-a-vpn-provider", text: "IP address of this firewall inside the tunnel, as the administrator of the other side or the VPN provider assigned it. Usually a single address, such as `10.8.0.2/32`." },
  addresses3: { doc: "vpn#connect-another-firewall", text: "Optional IP address of the tunnel interface, such as `10.255.0.1/30`. Needed for dynamic routing or monitoring over the tunnel. A policy-based tunnel works without one." },
  addresses4: { doc: "vpn#people-with-the-vpn-of-their-system", text: "Optional IP address of the tunnel interface. It can be in the client address pool, which reserves that address. Clients can then ping the firewall or use it as their DNS server." },
  addresses5: { doc: "vpn#openvpn-for-people-and-devices", text: "IP address of this firewall inside the OpenVPN tunnel, with the prefix length, such as `10.10.0.1/24`. Clients get addresses from the same network, which must not overlap with a network at either side. Add an IPv6 address for dual stack." },
  listenPort: { doc: "vpn#phones-and-laptops", text: 
      "UDP port on which WireGuard listens, such as 51820. It is open in every zone without a policy, as WireGuard does not answer packets without a valid key.\n" +
      "\n" +
      "Empty makes this firewall the initiator only. The tunnel is then listed under VPN clients.",
  },
  publicAddress: { doc: "vpn#phones-and-laptops", text: "Public FQDN or IP address of this firewall, such as `vpn.example.com`. It becomes the endpoint in the configuration of new clients. Use a dynamic DNS name if the address changes. Existing clients keep what they have." },
  clientNetworks: { doc: "vpn#phones-and-laptops", text: 
      "Split tunneling: networks that new clients route into the tunnel (AllowedIPs), such as `192.168.1.0/24`. Empty sends all their traffic through it (full tunnel), which then also needs a policy from the VPN zone to the internet.\n" +
      "\n" +
      "It is written into the client configuration, so existing clients do not change.",
  },
  publicAddress2: { doc: "vpn#openvpn-for-people-and-devices", text: "Public FQDN or IP address of this firewall, such as `vpn.example.com`. It is the `remote` line in the .ovpn files of new clients." },
  signIn: { doc: "vpn#openvpn-for-people-and-devices", text: 
      "What a client needs besides the certificate in its file:\n" +
      "- Certificate and password: also the password of the user, and the one-time code if the user has MFA. This is the default\n" +
      "- Certificate only: whoever has the file can connect\n" +
      "\n" +
      "Clients without a user always connect with the certificate alone.",
  },
  clientNetworks2: { doc: "vpn#openvpn-for-people-and-devices", text: "Split tunneling: networks that the server pushes to the clients as routes, such as `192.168.1.0/24`. Empty sends all their traffic through the tunnel (full tunnel), which then also needs a policy from the VPN zone to the internet." },
  serverName: { doc: "vpn#people-with-the-vpn-of-their-system", text: "Public FQDN of this firewall that users enter as the server, such as `vpn.example.com`. It is also the IKE identity, so the certificate must contain it." },
  certificate: { doc: "vpn#people-with-the-vpn-of-their-system", text: 
      "Server certificate for IKEv2. With one from a public CA, clients need no further setup. By default the internal CA of the firewall issues it, and you install that CA certificate on each client.\n" +
      "\n" +
      "It must contain the server name. The built-in client of Windows needs an RSA key.",
  },
  addressPool: { doc: "vpn#people-with-the-vpn-of-their-system", text: "IPv4 address pool for clients, such as `10.9.0.0/24`. Each connection gets one address. It must not overlap with an internal network." },
  addressPoolIpv6: { doc: "vpn#people-with-the-vpn-of-their-system", text: "IPv6 address pool for clients, a /64 such as `fd00:9::/64`. Empty gives clients IPv4 only, so their IPv6 traffic bypasses the tunnel." },
  remoteAddress: { doc: "vpn#connect-another-firewall", text: "FQDN or IP address of the remote IKE gateway, such as `branch.example.com`. Empty waits for the other side to initiate, for a peer with a dynamic address. The tunnel is then listed under VPN servers." },
  remoteId: { doc: "vpn#connect-another-firewall", text: "IKE identity (IDr) that the remote gateway presents, such as an FQDN or its IP address. It must match the local ID configured there. Empty expects the remote address." },
  localId: { doc: "vpn#connect-another-firewall", text: "IKE identity that this firewall presents. It must match the remote ID configured at the other side. Empty uses the IP address, so set an FQDN if this firewall is behind NAT or has a dynamic address." },
  presharedKey: { doc: "vpn#connect-another-firewall", text: "Pre-shared key (PSK) for IKEv2, the same on both gateways. Use a long random value, such as the one that `openssl rand -base64 32` gives." },
  remoteNetworks: { doc: "vpn#connect-another-firewall", text: 
      "Remote traffic selectors: subnets behind the other gateway, such as `10.20.0.0/16`. They have to match its local subnets. The firewall adds routes to them.\n" +
      "\n" +
      "Empty negotiates all addresses (route-based VPN). Then add static routes into the tunnel, or use dynamic routing.",
  },
  localNetworks: { doc: "vpn#connect-another-firewall", text: "Local traffic selectors: subnets on this side that may use the tunnel, such as `192.168.1.0/24`. They have to match the remote subnets of the other gateway. Empty negotiates all addresses." },
  localNetworks2: { doc: "vpn#people-with-the-vpn-of-their-system", text: "Split tunneling: networks that clients reach through the tunnel, such as `192.168.1.0/24`. Empty sends all their traffic through it. Some clients, such as the one of Windows, ignore this list and decide with their own setting." },
  clientDns: { doc: "vpn#people-with-the-vpn-of-their-system", text: "DNS servers that clients use while they are connected. Use an internal server, or this firewall, so that they resolve internal names. Empty leaves the DNS servers of the client unchanged." },
  clientDns2: { doc: "vpn#phones-and-laptops", text: "DNS servers that clients use while they are connected. Empty uses this firewall, if the zone of the tunnel has `dns` in its management access." },
  servers: { doc: "vpn#connect-to-an-openvpn-server", text: "Addresses of the OpenVPN server with the port, such as `vpn.example.com:1194`. With several, the next one is tried when one does not answer." },
  username: { doc: "vpn#connect-to-an-openvpn-server", text: "Username for the OpenVPN server (`auth-user-pass`). Only if the server asks for one besides the certificate." },
  password: { doc: "vpn#connect-to-an-openvpn-server", text: "Password for the OpenVPN server. It is stored encrypted and not shown again." },
  remoteNetworks2: { doc: "vpn#connect-to-an-openvpn-server", text: 
      "Networks behind the server, such as `10.20.0.0/16`. The firewall adds routes to them. Routes that the server pushes are shown, but never applied.\n" +
      "\n" +
      "To send internet traffic through the tunnel, add policy routing with this interface to a policy.",
  },
  protocol: { doc: "vpn#openvpn-for-people-and-devices", text: "Transport protocol. UDP is faster and the default. TCP passes networks that block UDP, but is slow on lines with packet loss, because both layers retransmit." },
  port: { doc: "vpn#openvpn-for-people-and-devices", text: "Port on which the server listens. The default is 1194. It is open in every zone without a policy. With TCP, ports 22, 53, 80 and the port of the web interface are not available, because the firewall uses them itself. Port 443 is available if nothing is published on it." },
  serverName2: { doc: "vpn#connect-to-an-openvpn-server", text: "Common name that the certificate of the server must have (`verify-x509-name`). Empty accepts every server certificate that the CA signed." },
  anyCertificate: { doc: "vpn#connect-to-an-openvpn-server", text: "Skips the check that the certificate is marked for a server (`remote-cert-tls server`). Only for old servers. Without the check, another client of the same VPN can impersonate the server." },
  keyProtection: { doc: "vpn#openvpn-client-settings-from-the-file", text: "How the static key protects the TLS control channel:\n- `tls-auth`: signs the packets\n- `tls-crypt`: signs and encrypts them, with one key for all clients\n- `tls-crypt-v2`: the same, with a key for each client\n\nIt must be the same as in the `.ovpn` file of the server." },
  sharedKey: { doc: "vpn#openvpn-client-settings-from-the-file", text: "Static key of the server for `tls-auth` or `tls-crypt`, or the client key for `tls-crypt-v2`, as in the `.ovpn` file. It is stored encrypted." },
  keyDirection: { doc: "vpn#openvpn-client-settings-from-the-file", text: "`key-direction` in the `.ovpn` file, usually 1 for a client. Bidirectional uses the whole key on both sides." },
  ciphers: { doc: "vpn#openvpn-client-settings-from-the-file", text: "Data ciphers that this client offers (`data-ciphers`). Empty offers AES-GCM and ChaCha20-Poly1305. CBC is only for servers older than OpenVPN 2.4." },
  digest: { doc: "vpn#openvpn-client-settings-from-the-file", text: "HMAC digest for `tls-auth` and for CBC ciphers (`auth` in the `.ovpn` file). The default is SHA-1, as in OpenVPN." },
  framing: { doc: "vpn#openvpn-client-settings-from-the-file", text: "For a server with `comp-lzo` or `compress`. Packets get the extra byte, but are never compressed, because compression can leak their contents." },
  encryption: { doc: "vpn#connect-another-firewall", text: 
      "Cipher suites for IKE and ESP:\n" +
      "- Strong: AES-GCM with elliptic-curve key exchange. Default for site-to-site\n" +
      "- Compatible: also AES-CBC with SHA-256 and DH group 14. Default for remote access, as some built-in clients need it",
  },
  postQuantum: { doc: "vpn#protection-from-quantum-computers", text: 
      "Adds a post-quantum key exchange (ML-KEM) to the classic one. Traffic that is recorded today then stays unreadable for a future quantum computer.\n" +
      "- Preferred: used if the other side supports it. This is the default\n" +
      "- Required: refuses peers without it\n" +
      "- Off: classic key exchange only",
  },
  mtu: { doc: "vpn", text: "Largest packet inside the tunnel, in bytes. Empty calculates it from the outer interface and the overhead of the VPN. Lower it, for example to 1280, if small requests work but large transfers hang." },
  file: { doc: "vpn#connect-to-an-openvpn-server", text: "The .ovpn file from the administrator of the server or the VPN provider. Servers, certificates and keys are taken from it. Scripts that the file refers to are never run." },
  user: { doc: "users", text: "Local user who owns this client. Policies can then match the user, and disabling the user ends the VPN access. Without a user, the client is known only by its own name." },
  disabled: { doc: "turning-off", text: "Refuses this client without deleting its keys. An open connection ends." },
  publicKey: { doc: "vpn#connect-another-firewall", text: "WireGuard public key of the peer, 44 characters in base64. The private key stays on the other side and is never entered here." },
  networks: { doc: "vpn#connect-another-firewall", text: "Allowed IPs of this peer: source addresses that are accepted from it, and destinations that are routed to it. For a single device its tunnel address, such as `10.8.0.2/32`, and for a site its subnets, such as `10.20.0.0/16`. Two peers cannot have the same network." },
  endpoint: { doc: "vpn#connect-another-firewall", text: "FQDN or IP address and UDP port of the peer, such as `branch.example.com:51820`. Empty waits for the peer to connect, for phones, laptops and peers with a dynamic address. One side needs an endpoint." },
  presharedKey2: { doc: "vpn#connect-another-firewall", text: "Optional symmetric key in addition to the public keys, the same on both sides. It also protects recorded traffic against a future quantum computer. Create one with `wg genpsk`." },
  keepaliveSeconds: { doc: "vpn#connect-another-firewall", text: "Persistent keepalive interval in seconds. Use 25 if either side is behind NAT, so that the NAT mapping stays open and the other side can start connections. Empty sends nothing while the tunnel is idle, which saves battery on phones." },
  name2: { doc: "vpn#people-with-the-vpn-of-their-system", text: "Username for EAP authentication in the VPN client of the operating system. It need not be the name of a firewall user." },
  password2: { doc: "vpn#people-with-the-vpn-of-their-system", text: "EAP password for this VPN client only, not the password of the firewall user. Empty generates a random one without showing it. To see it once together with a QR code or profile, use Add device instead." },
  addresses6: { doc: "vpn#openvpn-for-people-and-devices", text: "Static tunnel address of this client, from the network of the tunnel, such as `10.10.0.2`. Add an IPv6 address if the tunnel has one. The firewall assigns a free address by itself." },
  networks2: { doc: "vpn#openvpn-for-people-and-devices", text: "Subnets behind this client, if it is a router or another firewall, such as `10.20.0.0/16`. The firewall adds routes to them (`iroute`)." },
  file2: { doc: "vpn#connect-to-a-vpn-provider", text: "Configuration file that the other side created for this firewall: .conf for WireGuard or .ovpn for OpenVPN. Keys, addresses and endpoints are imported. DNS servers in it are ignored." },
  username2: { doc: "vpn#connect-to-a-vpn-provider", text: "Username for the OpenVPN server. Only if the server asks for one besides the certificate." },
  name3: { doc: "vpn#connect-to-a-vpn-provider", text: "Name of the new tunnel interface, such as `vpn0`. Up to 15 letters, digits and dashes." },
  zone2: { doc: "vpn#connect-to-a-vpn-provider", text: "Zone of the tunnel interface. Choose one or type a new name. Give a commercial VPN provider an external zone of its own, and never an internal one, because its servers are on the other end." },
  name4: { doc: "vpn#phones-and-laptops", text: "Name of the client, such as `anna-phone`. Letters, digits, dashes and underscores. It is shown in the status, the log and reports." },
  onlyWhenTheServerGave: { doc: "vpn#connect-to-an-openvpn-server", text: "Imports a new .ovpn file for this tunnel, for example after the certificate expired. It replaces servers, certificates and keys, and keeps the other settings." },
} satisfies Record<string, Topic>;
