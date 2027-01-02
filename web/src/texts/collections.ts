import type { Topic } from "../help";

/** Help behind the question marks of pages/collections.tsx. */
export const texts = {
  tags: { doc: "tags", text: "Matches only traffic with one of these tags. Tagging rules and policies set them. Empty matches any traffic." },
  description: { text: "Free text, for example why the entry exists or a ticket number. It has no effect." },
  disabled: { doc: "turning-off", text: "Keeps the entry in the configuration but does not apply it. What refers to it stays as it is. Automation and the watchdog can turn many entries on and off too." },
  type: { doc: "home-network", text: 
      "- Ethernet: a physical port\n" +
      "- VLAN: 802.1Q subinterface of a port, bond or bridge\n" +
      "- Bridge: several interfaces as one layer 2 network\n" +
      "- Bond: link aggregation with LACP or active-backup\n" +
      "- PPPoE: dial-up to an ISP\n" +
      "- Wi-Fi and cellular: a card or modem in this machine\n" +
      "- GRE, IPIP, 6in4, VXLAN, Geneve, L2TP: tunnels without encryption\n" +
      "- 6rd, DS-Lite, MAP-E, MAP-T: IPv4 and IPv6 transition at an ISP\n" +
      "- Tailscale, Headscale and ZeroTier: membership in an overlay network\n" +
      "- Cloudflare Tunnel, Pangolin and ngrok: publishing without an open port\n" +
      "\n" +
      "WireGuard, IPsec and OpenVPN are under Remote access.",
  },
  forAPortACard: { doc: "home-network", text: "Interface name in Linux. For a port, Wi-Fi card or modem it is the name that the system reports, such as `enp2s0`. For other types choose one, up to 15 characters, such as `br0` or `vlan20`." },
  zone: { doc: "policies#zones", text: "Zone of the interface. Policies apply between zones, so an interface without one passes no traffic. An interface can be in one zone only. Members of a bridge or bond need none, as the bridge or bond has it. Type a new name to create a zone." },
  parent: { doc: "home-network#vlans", text: "Port, bond or bridge that carries this interface. A VLAN is tagged on it, and PPPoE dials over it." },
  vlanId: { doc: "home-network#vlans", text: "802.1Q VLAN ID, 1 to 4094. The switch port at the other end has to carry the same VLAN tagged (trunk)." },
  controllers: { doc: "switches#create-vlans-on-the-switches", text: "Creates the VLAN on these switches or controllers as well, once the commit is confirmed. Deleting the VLAN here does not delete it there." },
  members: { doc: "home-network#several-ports-as-one-network", text: "Interfaces that the bridge or bond joins. They need no addresses of their own: IPv4 None and IPv6 Off. An interface can be a member only once." },
  bondMode: { doc: "home-network#several-ports-as-one-network", text: 
      "- LACP (802.3ad): uses all links at the same time. The switch needs a matching LACP group. A single connection still uses one link\n" +
      "- Active-backup: uses one link, the others take over when it fails. Works with any switch",
  },
  username: { doc: "home-network#internet-with-pppoe", text: "Username from the ISP, for PPPoE often in the form `name@isp`. Cellular connections rarely need one." },
  password: { doc: "home-network#internet-with-pppoe", text: "Password from the ISP. It is stored encrypted and not shown again." },
  mobileApn: { doc: "mobile-power", text: "Access point name of the mobile operator, such as `internet`. Empty lets the modem choose by the SIM card, which usually works. A private APN or a static address needs the right name." },
  mobilePin: { doc: "mobile-power", text: "PIN of the SIM card. The firewall tries it only while the card still allows three attempts, so that a wrong PIN does not lock the card." },
  mobileOnDemand: { doc: "mobile-power", text: "Connects only when the primary WAN is down, so no mobile data is used before. Failover then takes about half a minute instead of a few seconds." },
  mobileMonitor: { doc: "monitoring#monitors", text: "Fails over to the cellular connection while this monitor is down. Use one that pings an address on the internet through the primary WAN, as that also detects an outage at the ISP. Without a monitor, only a lost link triggers the failover." },
  mobileRoaming: { doc: "mobile-power", text: "Allows the modem to register in networks of other operators. Roaming outside your contract can be expensive." },
  tunnelEvpn: { doc: "routing#networks-over-several-sites-evpn", text: "Uses BGP EVPN as the control plane of this VXLAN: BGP finds the remote VTEPs and distributes the MAC addresses. In a bridge it extends the layer 2 network to all sites, in a VRF it routes between sites. Needs a BGP neighbor with EVPN." },
  tunnelRemote: { doc: "ipv6", text: "Hostname or IPv6 address of the AFTR (DS-Lite) or border relay (MAP-E) of the ISP, such as `aftr.example.net`. Many ISPs announce it through DHCPv6, others publish it. The IPv6 connection has to work first." },
  tunnelRemote2: { doc: "ipv6", text: "IPv4 address of the 6rd border relay of the ISP." },
  tunnelRemote3: { doc: "ipv6", text: "Default mapping rule (DMR) of MAP-T: the IPv6 prefix that represents the IPv4 internet, such as `2001:db8:ffff::/64`. Comes from the ISP." },
  providerRuleIpv6Prefix: { doc: "ipv6", text: "IPv6 prefix of the basic mapping rule (BMR) or the 6rd domain, from the ISP, such as `2001:db8::/32`." },
  providerRuleIpv4Prefix: { doc: "ipv6", text: "IPv4 prefix of the basic mapping rule (BMR), from the ISP. For 6rd, the part of the IPv4 address that all customers have in common, which can be empty." },
  providerRuleEaLength: { doc: "ipv6", text: "Number of embedded address (EA) bits, 0 to 48: the part of the IPv4 address and port set that is encoded in the delegated IPv6 prefix. Comes from the ISP." },
  providerRulePsidOffset: { doc: "ipv6", text: "Port set ID offset, 0 to 15. It defines how the shared port ranges are divided. The default is 6, other values come from the ISP." },
  providerRuleDraftAddress: { doc: "ipv6", text: "Builds the interface identifier as in draft 3 of MAP-E instead of RFC 7597. Some ISPs in Japan require it, such as those with v6plus." },
  tunnelRemote4: { doc: "routing", text: "IP address of the remote tunnel endpoint, such as `203.0.113.9`. These tunnels have no encryption and no authentication, so use a VPN over the internet." },
  tunnelLocal: { doc: "routing", text: "Source address of the tunnel packets. Empty uses the address of the interface that leads to the remote endpoint. Required for L2TP and EVPN, and for GRE and IPIP over IPv6." },
  tunnelFarEnds: { doc: "routing#networks-over-several-sites-evpn", text: "Address objects with the VTEPs that may send into this VXLAN. Empty allows the BGP neighbors with EVPN. VXLAN is not encrypted, so use a VPN over the internet." },
  tunnelRouteTarget: { doc: "routing#networks-over-several-sites-evpn", text: "BGP route target that decides which EVPN routes belong to this network, such as `65001:100`. Empty derives it from the VNI, which matches other firewalls that do the same. Set it when other routers use a fixed one." },
  tunnelId: { doc: "routing", text: "Identifier of the tunnel, the same at both ends: the key for GRE, the VNI for VXLAN and Geneve, the tunnel ID for L2TP. Optional for GRE." },
  tunnelPeerId: { doc: "routing", text: "L2TP tunnel ID that the remote side uses. Empty uses the same ID as this side." },
  tunnelSessionId: { doc: "routing", text: "L2TP session ID at this side. Empty uses the tunnel ID." },
  tunnelPeerSessionId: { doc: "routing", text: "L2TP session ID at the remote side. Empty uses the tunnel ID of the remote side." },
  tunnelPort: { doc: "routing", text: "UDP port of the tunnel. The default is 4789 for VXLAN and 6081 for Geneve. L2TP runs directly on IP (protocol 115), and uses UDP only if a port is set here." },
  tunnelTtl: { doc: "routing", text: "Time to live (hop limit) of the outer packets, 1 to 255. The default is 64." },
  addresses: { doc: "vpn#cloudflare-tunnel", text: "Address of this firewall on the link to the tunnel connector, from any unused network, such as `10.255.77.1/30`. The connector gets the next address, and published servers see that one as the client." },
  cloudflaredToken: { doc: "vpn#cloudflare-tunnel", text: "Token of the tunnel from the Cloudflare Zero Trust dashboard. The zone needs `dns` in its management access, a policy to the internet, and policies to the servers that you publish." },
  tailscaleNetworks: { doc: "vpn#tailscale", text: "Subnet router: local networks that devices in the tailnet can reach, such as `192.168.1.0/24`. Approve the routes in the Tailscale admin console too. Policies from the zone still apply." },
  tailscaleAcceptRoutes: { doc: "vpn#tailscale", text: "Installs the subnet routes that other devices in the tailnet advertise. Check that they do not overlap with your own networks." },
  tailscaleExitNode: { doc: "vpn#tailscale", text: "Advertises this firewall as an exit node, so that devices in the tailnet can send all their internet traffic through it. Approve it in the admin console. It also needs a policy from this zone to the internet." },
  tailscaleAuthKey: { doc: "vpn#tailscale", text: "Auth key from the Tailscale admin console, or from `headscale preauthkeys create`, to join without interaction. Empty shows a URL on this page after the commit, where an administrator of the tailnet signs in." },
  tailscaleServerUrl: { doc: "vpn#headscale", text: "URL of your Headscale server, such as `https://headscale.example.com`. Its certificate must come from a public authority." },
  controlServer: { doc: "vpn#headscale", text: "Server that authenticates the devices of the network and distributes their keys and routes. Headscale is one that you host yourself." },
  pangolinEndpoint: { doc: "vpn#pangolin", text: "HTTPS URL of the Pangolin server, without a path. Newt, the connector on this firewall, connects to it. Its certificate must come from a public authority." },
  pangolinSiteId: { doc: "vpn#pangolin", text: "ID of the site. Pangolin shows it together with the secret when you create a site of the type Newt. The zone needs `dns` in its management access, a policy to the server for TCP port 443 and UDP ports 51820 and 21820, and policies to the servers that you publish." },
  pangolinSecret: { doc: "vpn#pangolin", text: "Secret of the site. Pangolin shows it only once, when you create the site." },
  ngrokAuthtoken: { doc: "vpn#ngrok", text: "Authtoken from the ngrok dashboard. The zone needs `dns` in its management access, a policy to the internet for TCP port 443, and policies to the servers that you publish." },
  ngrokEndpoints: { doc: "vpn#ngrok", text: "Services to publish. Without authentication in the ngrok dashboard, everybody on the internet reaches them." },
  ngrokName: { doc: "vpn#ngrok", text: "Name of the endpoint on this firewall. The status shows its public URL under this name." },
  ngrokUrl: { doc: "vpn#ngrok", text: "Public address, such as `https://shop.example.com` or `tcp://1.tcp.ngrok.io:12345`. Reserve it in the ngrok dashboard first. Only your other ngrok endpoints reach a name that ends with `.internal`. Empty lets ngrok assign one." },
  ngrokProtocol: { doc: "vpn#ngrok", text:
      "How ngrok passes the traffic on.\n" +
      "- HTTP: to a web server without encryption\n" +
      "- HTTPS, verify certificate: to a web server with a certificate of a public authority for its upstream address\n" +
      "- HTTPS, do not verify: accepts any certificate, also a self-signed one\n" +
      "- TCP: any TCP service\n" +
      "- TLS passthrough: the server terminates TLS itself" },
  ngrokAddress: { doc: "vpn#ngrok", text: "Host name, IP address or address object of the server. A policy from this zone must allow the connection." },
  ngrokPort: { doc: "vpn#ngrok", text: "TCP port on which the server listens." },
  zerotierNetworkId: { doc: "vpn#zerotier", text: "ID of the network, 16 hexadecimal digits. The first 10 are the node ID of its controller. After the commit, authorize the node ID of this firewall there." },
  zerotierNetworks: { doc: "vpn#zerotier", text: "The network of the ZeroTier addresses, and networks behind other members. Addresses and routes outside of them are ignored, so the controller cannot redirect other traffic." },
  mode: { doc: "home-network", text: 
      "IPv4 addressing:\n" +
      "- Static: the addresses below\n" +
      "- DHCP: from a server, for example of the ISP. Also sets the default route\n" +
      "- None: for members of a bridge or bond, and for IPv6-only networks",
  },
  addresses2: { doc: "home-network", text: "IPv4 addresses with the prefix length, such as `192.168.1.1/24`, or the name of a subnet or allocation in IPAM. The first is the primary address. Next to an address from DHCP, additional ones need `/32`." },
  ipv6Mode: { doc: "ipv6", text: 
      "IPv6 addressing:\n" +
      "- SLAAC or DHCPv6: whatever the upstream router offers\n" +
      "- Prefix: a /64 from the prefix that a WAN interface got (prefix delegation)\n" +
      "- Static: the addresses below\n" +
      "- Link-local: only `fe80::/10`\n" +
      "- Off: for members of a bridge or bond",
  },
  prefixFrom: { doc: "ipv6", text: "Track interface: takes a /64 from the prefix that this WAN interface got through prefix delegation, and announces it to clients with router advertisements. Follows when the ISP assigns a new prefix. The WAN interface has to request a prefix." },
  prefixId: { doc: "ipv6", text: "Subnet ID: which /64 of the delegated prefix to use, 0 to 65535. A /56 has 256 of them. Each interface needs its own. Empty uses the VLAN ID or a free one." },
  addresses3: { doc: "ipv6", text: "IPv6 addresses with the prefix length, such as `2001:db8:1::1/64`, or the name of a subnet or allocation in IPAM. Use a /64 for networks with clients, as SLAAC needs it." },
  requestPrefix: { doc: "ipv6", text: "Requests a delegated prefix of this length from the ISP (DHCPv6-PD), 48 to 64. Often 56 or 48. Internal interfaces can then take their /64 from it. Empty requests none. The ISP may assign a smaller one." },
  mtu: { doc: "home-network#jumbo-frames", text: "Maximum transmission unit in bytes, 1280 to 9216. Empty uses 1500, or what the tunnel or PPPoE leaves (usually 1492). Jumbo frames (usually 9000) need the same value on all devices of the network and on the switch. The parent of a VLAN and the members of a bridge or bond are raised with it. PPPoE takes up to 1500 (RFC 4638) and falls back to 1492 if the ISP does not support it." },
  flowControl: { doc: "home-network#flow-control", text: "Ethernet flow control with pause frames (802.3x), negotiated with the switch.\n- Off: a full queue drops packets, which gives the lowest latency. Default of new installations\n- Receive only: stops sending when the other end asks\n- Send only: asks the other end to stop when the firewall is too busy\n- Receive and send: both. One slow device can then stall the whole link\n- Driver default: leaves it to the driver, often on\nA change renegotiates the link, which goes down for a few seconds." },
  xdp: { doc: "home-network#xdp-and-other-offloads", text: "eXpress Data Path: the driver of the network card handles packets before the network stack. IP reputation blocking drops listed senders there, which saves much processor time in an attack.\n- Native (driver mode), if supported: runs in the driver, on the processor, not in the card itself. Used when everything on the port is in the external zones of IP reputation blocking. Default\n- Off: nftables drops them instead. For a card that misbehaves\nThe link can go down for a moment when XDP starts or stops." },
  virtualFunctions: { doc: "host-devices#network-adapters-with-sr-iov", text: "How many virtual functions the network card makes for this port. Containers can have them as network adapters of their own, past the software networking of the firewall.\n\nPolicies, inspection and logs do not see that traffic. Nothing uses them until you choose one in a container.\n\nA change resets the card: the link goes down for some seconds, and containers with a virtual function of this port restart." },
  offloads: { doc: "home-network#xdp-and-other-offloads", text: "What the card and its driver take over, and what is in use now.\n- RSS: several receive queues, spread over the cores\n- Checksum, TSO and GRO: check, split and join TCP packets\n- UDP GRO: joins forwarded UDP packets, such as QUIC. Only used with two or more receive queues, as it is slower with one\n- Native XDP: early drop in the driver\n- IPsec (ESP): encrypts tunnels in the card\n- SR-IOV: the card can make virtual functions for containers\n- Flow offload: the card could forward connections itself. The firewall does not use it and forwards on the fast path" },
  anySource: { doc: "routing", text: "Turns off reverse path filtering (strict uRPF) on this interface. Normally packets are dropped as spoofed if the route back to the source uses another interface. Only for networks with asymmetric routing." },
  lldp: { doc: "devices#complete-the-map", text: "Link Layer Discovery Protocol (802.1AB): sends the name of this firewall and port to the neighbor, and shows the switch and port at the other end. The network map uses it. Leave it off on the WAN side, where the ISP would learn it." },
  zones: { doc: "policies#zones", text: "Groups of interfaces with the same level of trust. Policies control the traffic between zones, and everything that no policy allows is denied. Traffic between interfaces in the same zone follows the zone defaults." },
  interfaces: { doc: "policies#zones", text: "Interfaces in this zone. Each interface can be in one zone only." },
  access: { doc: "policies#zones", text: 
      "Services of the firewall itself that clients in this zone can use without a policy, such as `https` for this web interface and the API, `ssh`, `ping`, `dns` and `ntp`. `api` without `https` opens only the REST API and MCP, on the same port and with API keys. DHCP works wherever a DHCP server is set up.\n" +
      "\n" +
      "Never allow `https` or `ssh` in the external zone. Use a VPN for remote administration.",
  },
  addressObjects: { doc: "policies#address-objects", text: "Named addresses for policies, NAT, routes and other features. A change to an object takes effect everywhere it is used. Static objects are edited here and need a commit. Dynamic ones, such as FQDNs, feeds and devices, update by themselves. Subnets and addresses in IPAM are address objects too and share one namespace with these." },
  readyMade: { doc: "policies#ready-made-objects", text: "Predefined objects for private networks, bogons, multicast, public DNS servers and others. They cannot be edited. To change one, add an object with the same name, which then replaces it." },
  type2: { doc: "devices#static-and-dynamic-objects", text: 
      "- Static: hosts, subnets and ranges\n" +
      "- Group: other objects\n" +
      "- FQDN: resolved regularly\n" +
      "- External feed: a list from a URL\n" +
      "- Interface and zone: their networks, also when a prefix changes\n" +
      "- Device and user: their current addresses\n" +
      "- Route tag: prefixes with a tag\n" +
      "- Country: GeoIP\n" +
      "- Honeypot: senders that connected to the honeypot lately\n" +
      "- Dynamic: filled by the API, policies or monitors",
  },
  ipamObjects: { doc: "policies#objects-from-ipam", text: "Every subnet, static address and range in IPAM is an address object under its name, for policies, NAT, routes, groups and all other settings that take one. Edit opens the entry of IPAM. When its address changes there, it changes everywhere." },
  values: { doc: "policies#address-objects", text: "IPv4 and IPv6 hosts, subnets and ranges, such as `10.0.0.5`, `10.0.0.0/22` or `10.0.0.5-10.0.0.9`. Both families can be mixed in one object." },
  values2: { doc: "policies#address-objects", text: "Fully qualified domain names, such as `example.com`. The firewall resolves them regularly and uses all A and AAAA records. Wildcards are not possible. For services with many changing addresses, a web filter or app works better." },
  members2: { doc: "policies#address-objects", text: "Address objects in this group. The group holds the addresses of all of them." },
  interfaces2: { doc: "policies#address-objects", text: "The object holds the connected IPv4 and IPv6 subnets of these interfaces, and follows when an address or a delegated prefix changes." },
  zones2: { doc: "policies#address-objects", text: "The object holds the connected subnets of the interfaces in these zones, and networks that static routes and tunnels reach through them. The default route is left out, so an external zone stands for its own subnets and not for the internet." },
  devices: { doc: "devices#add-a-device-to-an-object", text: "Named devices whose current IPv4 and IPv6 addresses the object holds, also after a new DHCP lease." },
  kinds: { doc: "devices#all-devices-of-a-kind-in-a-policy", text: "All devices that fingerprinting recognises as one of these types, such as cameras or printers, including those that join later. Together with operating systems, a device has to match both." },
  systems: { doc: "devices#all-devices-of-a-kind-in-a-policy", text: 
      "Devices with one of these operating systems, as fingerprinting recognises them. Together with the type phone, Android means all Android phones.\n" +
      "\n" +
      "A device can fake its fingerprint. Use this to block, and named devices to allow.",
  },
  users: { doc: "users", text: "Current addresses of these users and groups: of their devices, their sign-ins and their VPN connections." },
  tags2: { doc: "tags", text: "Prefixes of all routes with one of these tags, from static routes and from dynamic routing." },
  hitHours: { doc: "decoy#use-the-senders-in-policies", text: "How long a sender stays in the object after its last connection to the honeypot, 1 to 720 hours. The default is 24.\n\nDevices on connected networks are tracked by MAC address, so the object follows them to another IPv4 or IPv6 address." },
  countries: { doc: "policies#address-objects", text: "GeoIP: networks used in these countries, updated every month. VPNs, mobile networks and cloud services can hide where somebody really is, so this lowers the noise but is no access control." },
  hostPart: { doc: "ipv6", text: "Interface ID of one device, such as `::10`. The object then holds only the address that the current prefix of the interface and this ID make. For a server behind a changing prefix. Empty uses the whole subnets." },
  catalog: { doc: "policies#address-objects", text: "Predefined threat feed or list, such as Spamhaus DROP, DShield, IPsum or Tor exit nodes. Choose Custom URL for a list of your own." },
  url: { doc: "policies#address-objects", text: "HTTP or HTTPS URL of a text file with one host, network or range per line. Lines that start with `#` or `;` are ignored. If a download fails, the last version stays in use." },
  refreshMinutes: { doc: "policies#address-objects", text: "Interval between updates in minutes, 1 to 10080. The default is 5 for FQDN objects and 60 for external feeds." },
  nat64AndDns64: { doc: "ipv6", text: "NAT64 with DNS64: IPv6-only clients reach IPv4 servers. The firewall translates the packets, and DNS64 synthesises AAAA records for names that have only A records. Policies treat the traffic as if it went straight to the external zone." },
  enabled: { doc: "ipv6", text: "Turns NAT64 and DNS64 on." },
  zone2: { doc: "ipv6", text: "Zone with the IPv4 internet connection to which the translated traffic goes." },
  ipv6OnlyNetworks: { doc: "ipv6", text: "Interfaces whose clients can do without IPv4. They get DNS64 answers, and the DHCP option 108 (IPv6-Only Preferred) tells clients that support it to drop IPv4. Others keep their IPv4 address." },
  prefix: { doc: "ipv6", text: "The /96 prefix that represents the IPv4 internet. The default is the well-known prefix `64:ff9b::/96`. Only change it if that one is already in use upstream." },
  n11NatNetmap: { doc: "policies#swap-whole-networks", text: "Static 1:1 translation of whole subnets in both directions: NETMAP for IPv4 and NPTv6 for IPv6. For overlapping networks over a VPN, or a stable internal IPv6 prefix. Policies still have to allow the traffic." },
  from: { doc: "policies#swap-whole-networks", text: "Zone of the internal network. Empty applies the translation to traffic from any zone." },
  to: { doc: "policies#swap-whole-networks", text: "Zone through which the translated traffic leaves, such as the one of the VPN or the internet." },
  inside: { doc: "policies#swap-whole-networks", text: "Internal prefix, such as `fd00:1::/56` or `192.168.1.0/24`. Each host is translated to the address with the same host part." },
  outside: { doc: "policies#swap-whole-networks", text: "Prefix of the same length that the other side sees. Hosts can be reached under it as well, if a policy allows it." },
  staticRoutes: { doc: "routing", text: "Routes that you define by hand in the main routing table. Connected networks need none, and interfaces with DHCP or PPPoE bring the default route along. To route by source, app or user, use policy routing in a policy." },
  destination: { doc: "routing", text: "Destination prefix, such as `10.20.0.0/16`, or an address object. `0.0.0.0/0` is the IPv4 and `::/0` the IPv6 default route. The most specific prefix wins." },
  gateway: { doc: "routing", text: "IP address of the next hop, in a directly connected network." },
  interface: { doc: "routing", text: "Sends the traffic into a point-to-point interface, such as a VPN, GRE, IPIP or 6in4 tunnel, instead of to a gateway." },
  metric: { doc: "routing", text: "Route metric, 0 to 65535. The lowest wins if several routes have the same prefix. Give a backup route a higher one." },
  tag: { doc: "tags", text: "Route tag. Routing protocols can filter by it when they redistribute routes, and an address object of the type route tag holds all prefixes with it." },
  monitor: { doc: "monitoring#monitors", text: "Monitor that checks whether the gateway works. While it is down, traffic uses the backup gateway, or the route is withdrawn if there is none." },
  backupGateway: { doc: "routing", text: "Next hop that is used while the monitor is down." },
  interface2: { doc: "home-network#fixed-addresses-and-names", text: "Interface whose clients get addresses. It needs a static address. Do not run a second DHCP server in the same network." },
  start: { doc: "home-network#fixed-addresses-and-names", text: "First address of the IPv4 pool, in the subnet of the interface. Leave room for servers and network devices with static addresses. Empty uses the DHCP range from IPAM, or serves only IPv6 if there is none." },
  end: { doc: "home-network#fixed-addresses-and-names", text: "Last address of the IPv4 pool. The pool should be larger than the number of clients, as unused leases stay reserved until they expire." },
  ipv6: { doc: "ipv6", text: 
      "How clients get an address from the IPv6 subnet of the interface:\n" +
      "- SLAAC: they choose their own. This is the default\n" +
      "- DHCPv6: this server assigns one (stateful)\n" +
      "- Both\n" +
      "\n" +
      "Android does not support DHCPv6, so do not use it alone for networks with Android devices.",
  },
  leaseMinutes: { doc: "home-network#fixed-addresses-and-names", text: "How long a client keeps its address, in minutes. The default is 720 (12 hours). Clients renew after half the time. Use a short one, such as 60, for guest networks with many changing devices." },
  dhcpGateway: { doc: "home-network#dhcp-options", text: "Default gateway that clients get (option 3). Empty is the address of this firewall on the interface. Another router has to be in the same subnet, and traffic of the clients to other networks then bypasses the policies of this firewall. `none` sends no gateway, for isolated networks." },
  dnsServers: { doc: "home-network#dns", text: "DNS servers that clients get, IPv4 and IPv6 (option 6, DHCPv6 option 23). Empty announces this firewall, which DNS filtering and local names need. `firewall` stands for it next to others, and needs `dns` in the management access of the zone." },
  ntpServers: { doc: "home-network#dhcp-options", text: "NTP servers that clients get (option 42, DHCPv6 options 31 and 56). Empty announces this firewall if the zone has `ntp` in its management access, and nothing otherwise. `firewall` stands for it next to others. Option 42 takes addresses, not names." },
  dhcpDomain: { doc: "home-network#dhcp-options", text: "Domain that clients append to short names (option 15, DHCPv6 option 24), such as `lab.example.com`. Empty sends the local domain of the DNS settings. Names of DHCP clients stay in the local domain of the firewall." },
  reservations: { doc: "home-network#fixed-addresses-and-names", text: "DHCP reservations: a fixed address for a MAC address. The address may be inside or outside the pool, but has to be in the subnet. Local DNS resolves the name." },
  dhcpOptions: { doc: "home-network#dhcp-options", text:
      "Further options that clients get. Choose a known one by its name or number, or type any other number from 1 to 254. `v6-` and a number, such as `v6-59`, is a DHCPv6 option.\n" +
      "- TFTP server name (66) takes a name, an address or a URL, which IP phones use for provisioning\n" +
      "- UniFi Network controller and CAPWAP controllers let access points find their controller\n" +
      "- Classless static routes (121) get the default gateway added, as clients ignore option 3 next to it\n" +
      "- `firewall` stands for the address of this firewall in the network, or its time zone\n" +
      "\n" +
      "An option without a value is not sent, even if the firewall would do so by itself.",
  },
  dhcpDeviceOptions: { doc: "home-network#dhcp-options", text: "Options for this device only. They win over those of the network, such as another default gateway (3), other DNS servers (6) or another boot file (67)." },
  dhcpCode: { doc: "home-network#dhcp-options", text: "Name of a known option, such as `tftp-server`, or its number, such as `66`. Known options with a DHCPv6 counterpart are sent there too when chosen by name." },
  dhcpType: { doc: "home-network#dhcp-options", text:
      "Encoding of the value:\n" +
      "- Auto: by what the value looks like, so 1.2.3.4 is an address, 300 a number and 01:04 bytes\n" +
      "- Text, also if it looks like something else\n" +
      "- Hexadecimal bytes, such as `01:04:c0:a8:01:0a`\n" +
      "- IP addresses\n" +
      "- Integer of 8, 16 or 32 bits, unsigned or signed\n" +
      "- Boolean: `on` or `off`",
  },
  dhcpAlways: { doc: "home-network#dhcp-options", text: "Sends the option even if the client does not request it in its parameter request list (option 55). Some phones and access points need this." },
  bootServer: { doc: "home-network#network-boot", text: "TFTP server with the boot files (next-server). Empty is this firewall, which serves the files under Boot files on this page." },
  bootBios: { doc: "home-network#network-boot", text: "File for PXE clients with a legacy BIOS (architecture 0), such as `undionly.kpxe` or `pxelinux.0`." },
  bootUefi: { doc: "home-network#network-boot", text: "File for PXE clients with x86-64 UEFI (architectures 7 and 9), such as `ipxe.efi` or `grubx64.efi`." },
  bootArm: { doc: "home-network#network-boot", text: "File for PXE clients with ARM64 UEFI (architecture 11), such as `ipxe-arm64.efi`." },
  bootHttp: { doc: "home-network#network-boot", text: "URL for clients with UEFI HTTP boot (architecture 16), which load the file over HTTP instead of TFTP. This firewall has no HTTP server for boot files, so name another one." },
  bootHttpArm: { doc: "home-network#network-boot", text: "URL for clients with ARM64 UEFI HTTP boot (architecture 19)." },
  bootIpxe: { doc: "home-network#network-boot", text: "Script for clients that already run iPXE, as a file on the TFTP server or a URL, such as `http://192.168.1.10/menu.ipxe`. Without one, they get no file, so that iPXE does not load itself in a loop." },
  bootFiles: { doc: "home-network#network-boot", text: "Files of the built-in TFTP server. It is read-only and answers only on interfaces whose DHCP server sends clients to this firewall. TFTP has no encryption and no sign-in, so do not store secrets in these files. Up to 256 MB per file and 1 GB in total. In a cluster, upload them to both members." },
  dhcpRelay: { doc: "home-network#a-dhcp-server-somewhere-else", text: "DHCP relay: forwards requests of clients to a DHCP server in another network. Do not use it on an interface with a DHCP server of this firewall." },
  interface3: { doc: "home-network#a-dhcp-server-somewhere-else", text: "Interface whose clients need addresses. Its own address tells the DHCP server which scope to use (giaddr)." },
  servers: { doc: "home-network#a-dhcp-server-somewhere-else", text: "IP addresses of the DHCP servers. IPv4 addresses are used for DHCPv4, IPv6 addresses for DHCPv6. With several, each gets the request." },
} satisfies Record<string, Topic>;
