# NG Firewall

A next generation firewall on standard Debian 13, for amd64 and arm64. A React
web interface and a command line in the style of Cisco and Juniper both use one
API, described in [api/openapi.yaml](api/openapi.yaml).

**Status: early development.** The first milestone covers zones, policies,
shared address objects, NAT, VLANs, bridges, link aggregation, PPPoE, tunnels, IPv6
with prefix delegation and translation from and to IPv4, traffic shaping, static and policy routes, VRFs, routing protocols, SD-WAN,
4G and 5G backup, battery backup, speed limits per device, DHCP, encrypted and dynamic DNS, device discovery between networks, IPTV, monitors,
alerts, troubleshooting tools, time, users and sign-in, VPN, services published through
a reverse proxy with automatic certificates and a web application firewall, policies by app, intrusion prevention and
containers. Do not rely on it to protect a network yet.

## Try it

Each [build](https://github.com/piwi3910/NG-Firewall/actions) makes an installer
ISO for both processors. Write it to a USB stick or start a virtual machine with
it. **It erases the disk you choose.** Installing needs no internet.

1. The machine needs UEFI or BIOS (amd64), two network ports, 2 GB of memory and
   a 16 GB disk.
2. The first port faces the internet and uses DHCP. The second serves
   192.168.1.0/24. With one port, that port is the inside.
3. After the restart the screen shows the address of the web interface and a
   setup code for the first sign-in.

### Small ARM boards

Boards without UEFI get a disk image of their own, `ng-firewall-VERSION-BOARD.img.xz`.
They are meant for low power, not for inspecting a gigabit line. **So far they only ran
on emulated machines, not on the boards themselves.** Please report how yours does.

| Image | Boards | Ports |
| --- | --- | --- |
| `raspberry-pi` | Raspberry Pi 4, 400, Compute Module 4, 3 | 1 |
| `orangepi-5-plus` | Orange Pi 5 Plus | 2 × 2.5 Gbit/s |
| `orangepi-r1-plus-lts` | Orange Pi R1 Plus LTS | 2 |
| `orangepi-zero3` | Orange Pi Zero 3 | 1 |
| `bananapi-r2-pro` | Banana Pi R2 Pro | 5 |
| `bananapi-m64` | Banana Pi M64 | 1 |

1. Write the image to a card of 16 GB or more, with Raspberry Pi Imager or balenaEtcher.
   The first start divides the rest of the card and restarts once. A card of 8 GB works
   as well, but has no room for the second system that updates need.
2. Without a screen on the board, open `ngfw-setup.txt` on the card first and write a
   password for the web interface and for root in it. They are set at the next start
   and removed from the file. This also helps when you forget one. Until you
   set one, root cannot sign in.
3. With one port, use a managed switch and VLANs to separate inside and outside, or
   add a USB network adapter **before the first start**. Its port then becomes the inside.

The Raspberry Pi 5 is missing: its network port needs a newer kernel than Debian 13 has.
The images for the Orange Pi 5 Plus and Banana Pi R2 Pro contain closed programs of
Rockchip that start the processor and memory, because no free ones are in Debian yet.
The boot loader itself is not updated together with the firewall.

`iso/board/build.sh` makes the images. `iso/board/boards.sh` says how to add a board.

Sign in on the console or with SSH (`ssh admin@192.168.1.1`) as `admin`, or another user
of the firewall, for the command line:

```
fw> configure
fw# set zone guest interface eth2
fw# set policy guest-web from guest to outside service web action allow
fw# show | compare
fw# commit
fw# confirm
```

`commit` goes back to the previous version after 5 minutes, unless you type `confirm`.
So a change that cuts off your own connection undoes itself. `commit confirmed 20`
waits 20 minutes. Scripts use `commit permanent`, which keeps the change without asking.

## Objects and tags

Address objects stand for addresses everywhere: in policies, NAT, policy routes,
static routes, speed limits, published services and BGP filters. Besides fixed
addresses, DNS names, lists from the web and interfaces, an object can follow

- a `zone`: the networks on its interfaces and those behind them, without the
  default route,
- a `device` or a `user`: the addresses they have now, and the hardware address
  where the sender is asked for,
- a `tag`: the networks of all routes with that tag,
- a `country`: the networks used there, such as `set address benelux type country
  country BE country NL country LU`. The firewall downloads them every month from
  DB-IP, see [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0). A VPN or a mobile
  network can hide where somebody is.

An object without contents matches nobody.

Static objects, groups of them and names from the address plan also stand for typed addresses:
gateways, DNS and DHCP servers, the target of a port forward, networks behind a VPN,
SD-WAN sites, BGP networks, RADIUS clients, SSH servers and log servers. Such as

```
fw# set address nas value 192.168.1.10
fw# set destination-nat web from outside protocol tcp port 443 target nas
fw# set route 10.20.0.0/16 gateway core-router
```

`rename address nas to store` gives an entry another name, also everywhere it is used,
and `references address nas` lists those places. Both work for zones, services, interfaces,
users, tags and all other named entries, and the web interface does the same. What a dynamic object
holds at the moment does not move to its new name.

Where one address is needed, the object must have exactly one. A host name that is
also the name of an object with several addresses stays a host name.

**Tags** mark traffic and routes. A tag is on a whole connection, in both directions.

```
fw# set tag voice number 1 dscp ef
fw# set tag partner number 2 community 65001:200
fw# set tag bulk number 3
fw# set tagging phones from inside source phones tag voice
fw# set route-policy calls from inside tag voice gateway 198.51.100.1
fw# set policy guests from guest to outside action allow set-tag bulk
fw# set source-nat bulk to outside tag bulk address 203.0.113.7
fw# set routing ospf redistribute static redistribute-tag partner
```

- **Tagging rules** look at a connection as it arrives, before port forwards and
  before the way out is chosen. The first match sets the tag. They can ask for
  the priority (DSCP) that a phone or switch wrote into the packet.
- **Policies** match tags, and `set-tag` replaces the tag. That is too late for
  policy routes and port forwards, but counts for source NAT and speed limits.
- Port forwards, source NAT, policy routes with or without SD-WAN, and speed
  limits match tags with `tag`.
- **NAT** takes the same objects. Port forwards can be limited to `source` objects, and their
  port can be a service object. Source NAT rules also match `destination` and
  `service`, and `keep` leaves the sender unchanged, such as towards a VPN.
- A tag with `dscp` writes that priority into every packet, which traffic shaping and
  other routers follow. Those connections do not use the fast path.
- **On routes** a tag is a number in OSPF, IS-IS and RIP, and a community in BGP. Set it with
  `tag` on a static route or a BGP neighbor. `redistribute-tag`, `accept-tag`
  and `announce-tag` choose routes by it. A neighbor chooses the communities it
  sends, so combine `accept-tag` with `accept` for neighbors you do not run.

`show connections tag voice` lists what has a tag, and `test policy` tells which
rule set it.

## Address plan

Plan your networks and addresses once and use their names everywhere:

```
fw# set subnet company prefix 10.0.0.0/8
fw# set subnet lan prefix 10.1.1.0/24
fw# set allocation lan-dhcp subnet lan address 10.1.1.100-10.1.1.199 use dhcp
fw# set allocation nas subnet lan address 10.1.1.10 mac 00:11:22:33:44:55
fw# set interface eth2 mode static address lan
fw# set dhcp eth2
fw# set policy guests-to-nas from guest to inside destination nas action allow
fw# run free-address lan
fw# run show address-plan
```

- **Subnets** lie inside each other by their addresses. The firewall takes the
  first address of a subnet, unless `gateway` says another. An address belongs
  to the smallest subnet around it. Overlaps, addresses given twice and
  addresses outside their subnet are refused.
- **The names are address objects**, for policies, NAT, routes, groups and
  everything else that takes one. A changed address changes everywhere.
- **Interfaces** take their address from a subnet or an allocation. **DHCP**
  without a range takes the `dhcp` allocation of its network, and always gives a
  device with a `mac` its planned IPv4 address. **DNS** knows planned devices by name.
- **Free addresses.** `free-address lan` finds the lowest free address, `count 50`
  a range and `length 24` a whole network. It also looks at the draft, DHCP leases and
  devices on the network. It changes nothing: the web interface puts the
  result in the draft, on the command line you do that. Phone VPN and containers
  choose networks and addresses that are not planned.

**With several firewalls**, the plan of the central server goes to all of them by
itself and overrides theirs. Say who uses each part:

```
fw# set subnet site-dubai prefix 10.3.0.0/16 firewall dubai
```

- Only that firewall hands out addresses of the subnet and what is inside it, so
  two sites never give out the same one, also while the server is down. It can
  divide its part further. DHCP from the part of another site is refused.
- The server gives addresses from everything else, and from subnets of several
  firewalls. It asks the firewalls what they use and warns when two use the
  same network. A firewall that is away counts with its last answer, until the
  server restarts.
- Update managed firewalls before you make the plan. Older versions refuse it.

IPv6 networks from the provider can change, so they are not planned. Use private
ones, such as fd12:3456::/48.

## Routing

```
fw# set route-policy backup-line from inside source cameras gateway 198.51.100.1 strict
fw# set routing ospf interface eth2 password "a password"
fw# set routing bgp as 65001 network 10.1.0.0/16 neighbor 192.0.2.1 as 65002 accept partners bfd
fw# set interface site2 type gre mode static address 10.255.0.1/30 tunnel remote 203.0.113.9
fw# set vrf lab interface eth3
```

- **Policy routes** send traffic another way by zone, address objects and
  service. The first match decides. `strict` drops the traffic while that way is
  down, `normal` makes an exception. Answers to connections from outside leave
  where the connection came in.
- **BGP, OSPF, IS-IS, RIP and BFD** run in FRRouting, which starts only when one
  of them is configured. `show routing` lists the neighbors, `show routes` all
  routes in force. A neighbor needs no policy to reach the firewall.
- **Tunnels** (`gre`, `ipip`, `sit`, `vxlan`, `geneve`, `l2tp`) do not encrypt.
- **EVPN** connects many sites with one VXLAN interface. BGP finds the sites and
  tells where each device is, see below.
- **VRFs** are separate routing tables. An interface in a VRF cannot offer DHCP,
  DNS or time.

### Networks over several sites (EVPN)

```
fw# set routing bgp as 65001 neighbor 10.0.0.2 as 65001 evpn
fw# set interface vx-office type vxlan mode none tunnel evpn local 10.0.0.1 id 100
fw# set interface office type bridge mode static address 10.50.0.1/24 member eth3 member vx-office
fw# set interface shops type vxlan mode none tunnel evpn local 10.0.0.1 id 4000
fw# set vrf red interface shops interface eth4
fw# set vrf red routing bgp as 65001 redistribute connected
fw# set zone sites interface shops
```

- **In a bridge**, the interface stretches that network: devices at all sites
  with the same number are on one network. Policies apply to what enters or leaves
  the bridge, not between devices on it.
- **In a VRF**, without a bridge, it routes: each site announces its networks of
  the VRF, and policies decide about traffic from and to the zone of the interface.
  To announce the way to the internet, add `network 0.0.0.0/0` to the BGP settings
  of the VRF, which needs a default route in it.
- Only the BGP neighbors with `evpn` can send into the tunnel. If other sites
  send too, such as behind a route reflector, name them with `far-end`, an address
  object. EVPN does not encrypt. Across the internet, use the address of a VPN
  interface as `local`.
- `show evpn` lists the sites and the devices. Other routers work too, if they
  use VXLAN. Set `route-target` when they do not make it from the number.
- Tunnel packets are 50 bytes larger. Devices on a stretched network need an MTU
  of 1450, unless the networks between the sites carry more.
- It does not work in a cluster yet, and far ends have IPv4 addresses. One
  firewall is the gateway of a stretched network, not one at each site.

## IPv6, and IPv4 beside it

A new firewall asks the provider for an IPv6 prefix and gives a part of it to the
inside. IPv4 and IPv6 then work side by side, under the same policies.

```
fw# set interface dsl request-prefix 56
fw# set interface lan prefix-from dsl
fw# set address nas type interface interface lan host-part ::10
fw# set policy publish-nas from outside to inside destination nas service web action allow
fw# set dhcp lan ipv6 both reservation nas mac 00:11:22:33:44:55 address 192.168.1.10 host-part ::10
fw# set nat64 enabled true zone outside ipv6-only-network phones
fw# set interface four type dslite mode none tunnel remote aftr.example.net
```

- **With PPPoE**, move `request-prefix` from the port to the PPPoE interface, and
  let the inside take its part from there. It also works next to a fixed IPv4
  address.
- **Address objects of the type `interface`** hold the networks of an interface,
  or with `host-part` one device in them. They follow within seconds when the
  provider changes the prefix. `dynamic-dns` can publish such a device.
- **Devices choose their own address** unless `ipv6` of the DHCP server is
  `assigned` or `both`. Android cannot use assigned addresses.
- **NAT** is not needed for IPv6. For a line without a prefix, `ipv6 true` in a
  source NAT rule shares the address of the firewall. `inside-prefix` and
  `outside-prefix` translate a whole network one to one. Port forwards take IPv6
  targets as well.
- **NAT64 and DNS64** let devices without IPv4 reach IPv4 servers. Policies about
  IPv4 addresses, users and zones hold for them. Phones and computers that
  support it stop using IPv4 in an `ipv6-only-network`, others keep it. The
  translator is a normal program and slower than the fast path, does not follow
  policy routes or SD-WAN, and reaches only the internet, not IPv4 devices inside.
  With DNS filtering, all devices of such a network count as one.
- **Providers with only one of the two**: `dslite`, `map-e` and `map-t` carry IPv4
  over IPv6, `6rd` and `sit` (6in4) IPv6 over IPv4. The numbers for `map-e`,
  `map-t` and `6rd` come from the provider and are typed in. The firewall does
  not read them from the DHCP answers of the provider:

  ```
  fw# set interface four type map-e mode none tunnel remote 2001:db8:ffff::1
  fw# set interface four provider-rule ipv6-prefix 2001:db8::/40 ipv4-prefix 192.0.2.0/24 ea-length 16
  fw# set interface six type 6rd mode none tunnel remote 192.0.2.1
  fw# set interface six provider-rule ipv6-prefix 2001:db8::/32
  fw# set interface lan prefix-from six
  ```

  With an address that customers share, connections use only your ports, and a
  port forward works only on one of those. There can be one interface for IPv4
  and one for 6rd, not in a VRF or a cluster. All traffic of `map-e` goes
  through the gateway of the provider, also to other customers. For `map-t` the
  provider must give a prefix, not only an address.
- **DHCPv6 in another network**: `dhcp-relay` takes IPv6 addresses of servers too.
  Prefixes for routers behind it are not passed on.
- **Television over IPv6**: `set igmp-proxy ipv6 true` passes on what receivers
  ask for.
- **VPN users** get IPv6 next to IPv4: phones from a private network of their own,
  under the address of the firewall on the internet, other WireGuard devices from
  the IPv6 address of the interface, and IPsec users from `address-pool-ipv6`.
  Phone tunnels made before this have IPv4 only.
- **Cloudflare Tunnel** reaches your services over IPv4. Visitors can use IPv6,
  because Cloudflare takes care of their side.

## Mobile backup, power and devices

```
fw# set interface wwan0 type mobile mode none mobile apn internet monitor internet-ok
fw# set zone outside interface wwan0
fw# set ups connection usb
fw# set device-limit kids device tablet with outside download-mbit 20 upload-mbit 5
fw# set interface eth1 lldp
```

- **4G and 5G** modems that ModemManager supports connect as an interface of the
  type `mobile`. Put it in the zone of the internet. It takes over when no other
  connection has a link, or while a monitor is down, which must test something on
  the internet over the main connection. With `on-demand` it uses no data before
  that. Connections start again when the line changes. IPv6 goes along
  when the mobile network has it, under the address of this firewall. With SD-WAN
  it carries IPv4 only. As a
  default line of SD-WAN it is always connected, and SD-WAN decides when it is used. USB
  sticks that behave like a small router are ordinary ports with DHCP.
- **UPS**: on a USB cable, or shared by another machine with NUT, such as a NAS.
  The firewall shuts down when the battery has 20 percent or 5 minutes left, and
  a UPS on a cable then switches its outlets off, and on again with the power. A
  monitor of the type `ups` runs actions during a power cut.
- **Speed limits** hold for each device on its own. More than the limit is
  dropped, so the line can still fill up: use traffic shaping for calls and
  games. A limit on a zone or an address object counts every address by itself,
  and a device often has several with IPv6. Name the device to add them up.
  Limited devices skip the fast path. Decrypted web traffic is not limited.
- **LLDP** shows which switch and port each interface is connected to. Leave it
  off towards the internet, because it also tells the name of this firewall.

`show mobile`, `show ups` and `show lldp` tell the state.

## SD-WAN

Several internet lines work as one, and sites are connected over whichever line
is best at the moment. All of it runs on each firewall by itself: if a hub or the
server for central management is down, everything that does not have to pass
through it goes on.

```
fw# set sdwan line fiber interface pppoe0 number 1 target 9.9.9.9
fw# set sdwan line lte interface wwan0 number 2 target 1.1.1.1
fw# set sdwan default-line fiber
fw# set sdwan default-line lte
fw# set sdwan quality voice latency-ms 150 jitter-ms 30 loss-percent 2
fw# set route-policy calls from inside service sip line fiber quality voice
fw# set route-policy calls line lte
```

- Each line is measured twice a second. After five lost measurements it is down,
  and new connections take the next one. `show sdwan` shows the delay, its
  variation, the loss and what is in use.
- A policy route takes the first of its lines that is good enough for its
  `quality`. `prefer` can choose the shortest delay, the steadiest or the least
  loss instead, or `share` the connections by the `weight` of the lines.
- Connections to the internet break when they change the line, because the
  address changes. Those between sites go on.

To connect sites, give every firewall the same list of them. It holds no secrets.

```
fw# set sdwan name warehouse zone sites
fw# set sdwan site office hub 1 public-key ... network 10.1.0.0/16
fw# set sdwan site office line 1 address office.example.com
fw# set sdwan site warehouse public-key ... network 10.2.0.0/16
fw# set sdwan site warehouse line 1
fw# set policy to-sites from inside to sites action allow
```

- With central management, put the list of sites in a shared configuration. The
  button "Collect from the firewalls" on its SD-WAN page fills it, and gives the
  server the same list. Mark the hubs and check the addresses afterwards.
- Each firewall makes its key at the first commit with a name. `show sdwan`
  prints the public one.
- All sites connect to the hubs over every pair of lines, with WireGuard. A site
  behind the address translation of a provider needs no address of its own. Sites
  with `direct` also connect to each other.
- A second hub takes over when the first cannot be reached. Policies at the hub
  decide what may pass from site to site.
- `site office` in a policy route sends traffic to the internet through that hub.
- **Acceleration** (`set sdwan acceleration enabled`, on both firewalls) makes TCP
  connections between sites faster over slow, long or lossy lines. The firewalls
  take over the connection on the line between them: lost packets do not slow it
  down, the first data goes along with the first packet, and what can be
  compressed is. Policies, inspection and the log at both ends see the real
  addresses, and the rest goes on without it when a proxy stops.
  `show acceleration` tells what it does. Encrypted data does not get smaller.
  Some things change: a program is connected before the server has answered, so
  a closed port shows as a connection that ends at once (`except-service` leaves a
  service alone), and accelerated connections end when a hub or the proxy fails.
- Limits: four lines for each site and four hubs. No VRFs. What a policy
  route sends into a tunnel does not use the fast path. IPv6 connections to the internet change to another
  provider only with `strict`, because their addresses belong to one provider.

## Users and sign-in

Users, groups and devices are part of the configuration. A role says what
somebody may do on the firewall: `admin`, `operator`, `viewer` or `updater`
(dynamic objects only). A policy can name users and groups. It then applies to
their devices, and with `sign-in identify-devices` to where they are signed in.
A device is recognised by its address, which can be faked, so this is not proof
of who uses it. An unknown device never matches such a policy.

```
fw# set user ann role viewer password "a long password"
fw# set device tablet user ann mac 02:00:00:00:00:0a
fw# set policy bedtime from inside to outside user ann action reject
```

`two-factor` sets up an authenticator app, `password` changes your password and
`token add` makes a token for a program, which sends it as `Authorization: Bearer` or in `NGFW_TOKEN`. `show audit` lists who signed in and changed what.
On the console, root can always set a new password for `admin`: type `ngfw`, then
`password`.

Users of the firewall whose role lets them read or change it also sign in on the
console and with SSH, in zones with `ssh` access. They get the command line and
nothing else: no shell, no files, no `scp` and no forwarding. Use the password, or a
key added with `set user ann ssh-key`. The code of a second factor is asked after
that. Only root gets a shell, on the console with its password and with SSH only with
a key in `/root/.ssh/authorized_keys`. Names with other characters than letters,
digits, dash and underscore, and names that Linux itself uses, only work in the web
interface. So do users who exist only at an outside service.

One administrator with a password on the firewall always stays. Others can sign
in through a service you add under Sign-in:

- **Google and other OpenID Connect services.** The firewall needs a real domain
  name, set as the address of the web interface. In the Google Cloud console make
  an OAuth client of the type web application with the redirect address that the
  Sign-in page shows, and enter its ID and secret. Google does not send groups:
  give each user a mail address, or name your domain and a group for everyone.
- **SAML.** Enter the metadata address of the service, and give it the one that
  the Sign-in page shows.
- **LDAP and Active Directory.** `ldaps://`, or `ldap://` which switches to TLS.
  A connection without TLS is refused.
- **RADIUS.** The server must send a Message-Authenticator, because answers
  without one can be forged (CVE-2024-3596).

Somebody from outside can sign in when the configuration has a user for them
(same mail address, or for LDAP and RADIUS the same name and no password), or a
group that lists one of their outside groups. Somebody removed from the service
stays signed in until the session ends, 12 hours unless you change it.

## Guest Wi-Fi

Devices in the zones you choose see a page of the firewall first. They get
further once somebody accepts your terms, enters a voucher or signs in as a user.
It works with any access points, as long as guests have their own zone, such as a
VLAN. It is off until you turn it on.

```
fw# set guest-access enabled zone guest method terms method voucher
fw# set guest-access title "Seaside Guest House" terms "Use this network fairly."
fw# set policy guest-internet from guest to outside action allow
fw# commit
fw# confirm
fw# exit
fw> voucher add count 10 hours 48 for "Room 12"
fw> show guests
```

- The zone needs a fixed IPv4 address, `dns` in its access settings, and a policy
  that says where guests may go. `test policy` tells whether a device waits on
  the page.
- **Vouchers** count from the first use. They work at once, without a commit, and
  the web interface prints them. Deleting one, or `clear guest <hardware
  address>`, ends its devices and their connections within seconds.
- **Signing in with a password** works for the users and groups you list, also
  from LDAP and RADIUS, but not with Google or SAML. The page then needs a
  `certificate`. The first name in it becomes the address of the page, which the
  firewall itself answers for guests. Policies can name these users.
- With a certificate, new phones and laptops also find the page through DHCP
  (RFC 8910). Without one they find it because pages without TLS lead there.
- `allow` lists address objects that everybody reaches before signing in, and
  `devices` lists devices that never sign in, such as a printer.

Limits: a device is known by its hardware address, which can be faked, so this
keeps honest guests in order and is no lock. Names can be looked up before
signing in. The buttons of the page are in English. Guests who get their address
from another router than this firewall cannot use it.

## Assistant

An outside language model can explain the firewall, look for problems in the
configuration and the logs, and propose fixes. It is off until you turn it on.
It needs a key for the Claude API, which you pay for:

```
fw# set assistant enabled api-key <key>
fw# commit
fw> assistant check
fw> assistant ask "Why can the TV not reach the NAS?"
fw> assistant apply 1
fw> confirm
```

- **It only reads.** A fix is a proposal until an administrator applies it. The
  list of changes and the warnings come from the firewall, not from the model, and
  applying does exactly that or nothing. Unless you say otherwise, it goes back by
  itself when nobody confirms it within 5 minutes.
- **It cannot be talked into more.** Outsiders can write text into logs and host
  names to mislead it. So it has no function that changes something, and a proposal
  about users, groups, devices, sign-in, secrets, webhooks, decryption, containers,
  telemetry, the SSH bastion, central management or the assistant itself is refused. A
  misled model can still propose something unwise, so read the changes.
- **What leaves the firewall:** your questions and the parts of the configuration,
  status and logs that it asks for, each listed in the conversation. That includes
  addresses and names. Stored passwords and keys are replaced first, and so is what
  looks like one in a log. `without-logs` keeps the logs and the audit record here.
- `check-hours 24` looks for problems every day and reports an event when it finds
  some. `daily-tokens` limits the cost.

Only administrators can use it. Conversations are kept in memory and are gone
after a restart. It works with one Claude model at a time, `claude-opus-5-6` unless
you set another.

## Central management

One firewall can manage others, at home, in other locations or in a cloud. Make
it a server and let the zone they come from in:

```
fw# set central role server address central.example.com
fw# set zone outside access central
fw# commit
fw> central invite dubai
```

Type the command it prints on the other firewall, or paste it under Central
management. That firewall then keeps a connection to the server on TCP port 8444,
so it can be behind any router. Only this service is open there, not the web
interface. Both sides remember the key of the other.

- **Work on any of them** from the web interface of the server, with the choice
  above the menu, or with `ngfw -firewall dubai`. On the firewall, `set central
  server-role viewer` limits what people at the server may do.
- **Share configuration.** What is in `central shared <name> config` goes to the
  firewalls you name, or to all. It is written like the rest of the
  configuration. Interfaces, zones, VRFs, users and settings of one machine cannot be
  shared. Policies refer to zones by name, so use the same names everywhere. An
  empty or false setting says nothing, and leaves the one of the firewall.
- **Who wins** when a firewall has its own entry with the same name: the server,
  and then the entry cannot be changed on the firewall. With `on-conflict local`
  the firewall wins, and the shared one only fills gaps.
- `central preview` shows what the draft would change on each firewall, and which
  one would refuse it.

```
fw# set central shared baseline all config policy no-telnet from inside to outside service telnet action reject
fw# run show central
```

The server signs what it shares. Each firewall checks it, commits it as a version
of its own and keeps it only if it can still reach the server afterwards.
Otherwise the previous version returns within two minutes. When the server is
down, everything stays in force, also after a restart, and each firewall can be
changed locally except for what the server insists on. `central leave` ends that
without the server.

The identity of a firewall and of a server is in `/var/lib/ngfw/central.key`.
Keep a copy of the one of the server: without it every firewall has to join again.

## Cluster of two firewalls

Two firewalls can work as one. When one fails, the other takes over its
addresses, and connections go on. Connect the same ports of both to the same
networks, and one spare port of each directly to the other with a cable:

```
first>  cluster create fw-1 eth3
first>  cluster invite fw-2
second> cluster join <the code it prints>
first>  show cluster
```

Both have the same configuration from then on, and you can change it on either.
The addresses of the interfaces belong to the cluster, so devices keep using the
ones they know. `Cluster` in the web interface does the same.

- **Active/backup** is the start: the first member does all the work and the other
  waits. After a repair the work stays where it is.
- **Active/active** gives the second member interfaces of its own. Traffic between
  interfaces on different members crosses the cable. With a public address for
  each member, both can use the same internet line:

  ```
  fw# set cluster member fw-2 interface guest
  fw# set cluster member fw-2 address 203.0.113.3/24
  ```

  Each still takes over everything when the other fails, so one must be able to
  carry all of it. `set cluster failback false` keeps the work where it is after
  a repair.
- **Updates**: `cluster standby fw-1` hands its work over first, and `cluster
  active fw-1` gives it back.
- A member that loses the connection on a port hands over its work if the other
  one has more working ports. When only the cable breaks, the members still see
  each other through the networks, so they do not both take the same address.

If both were changed while they could not reach each other, the one with more
changes wins, and an event tells you. The other configuration stays in the
history of its firewall.

Limits: two members, with ports of the same names and the same software version.
Lines that get their address from the provider (DHCP and PPPoE) reconnect at a
failover, which ends the connections through them. Connections through a
published service or the SSH bastion, decrypted connections, and sign-ins to the web interface, start
again. A draft that is not committed stays on its firewall, and so do logs and
SSH recordings.

Everything else follows the work:

- **VPN, Tailscale and Cloudflare Tunnels** run on the member that serves their
  interface and connect again after a failover, which can take half a minute.
  Give a tunnel to the member that has the internet address it uses.
- **Routing protocols** run on the first member, or on the one that replaces it.
  With them, one member does all the work.
- **SD-WAN** measures and chooses lines, and has the tunnels to other sites, on
  the member that does the work. `show sdwan` on the other one shows no lines.
  With SD-WAN, one member does all the work.
  Accelerated connections to other sites end at a failover, and new ones are
  accelerated again as soon as the firewalls have found each other.
- **Mobile connections** need a modem and a SIM card in each member. Only the
  member that does the work goes online with its own. With a mobile connection,
  one member does all the work.
- **DNS filtering** runs on both members, each with its own log of questions.
- **VRFs and Tailscale** belong to the first member while both work.
- **Your own containers** run on the member that serves their network. The other
  one starts them at a failover, which can take a few minutes, and has its own
  copy of their data: what a container saved on one is not on the other.
- **Dynamic DNS, monitors, schedules and device discovery** work on one member
  at a time. Discovery only joins networks that the same member serves.
- **IPv6 networks from the provider** reach only interfaces of the member that
  has the internet line.
- **Bridges** of several ports use the spanning tree protocol, because both
  members join the same networks. The switches must let it pass.

## Wi-Fi accounts (RADIUS)

Access points and switches can ask the firewall who may join. Each person then
has a name and password of their own instead of one that everybody knows, and an
account can end without a change for the others. It is off until you turn it on.

```
fw# set radius enabled from inside
fw# set radius-client ap-hall address 192.168.1.10 secret kd83-hhf2-9sla-0dke
fw# set network-account anna user anna vlan 20 password "blue horse 17"
fw# set network-account visitor vlan 30 password welcome-2027 expires 2027-01-15T00:00:00Z
fw# set device printer mac 00:11:22:33:44:55 admit vlan 40
fw# commit
fw> show radius
```

- **Wi-Fi accounts** in the web interface suggests a password and a secret. Write
  them down, as they are not shown again after saving.
- On the access point, choose WPA2 or WPA3 Enterprise (802.1X on a switch), with
  the address of the firewall on that network, port 1812, port 1813 for
  accounting, and the secret.
- Devices join with PEAP (MSCHAPv2) or TTLS. They must trust the certificate of the
  firewall, which `show vpn-certificate` prints, and may ask for its domain,
  `radius.ngfw.internal`. A device that does not check it can be tricked into
  giving its password to a false access point.
- Policies for a user apply to devices that joined with an account of that user,
  on networks that the firewall itself routes.
- `admit` lets a printer or camera in by its hardware address, when the access
  point or switch asks for that. Others can fake such an address, so give those
  devices a VLAN of their own.
- Access points are told to ask again every hour. A device that is already
  connected can stay up to an hour after its account ends, or longer when the
  access point ignores this. Its user loses the policies at once.
- The configuration contains the network passwords, because this way of signing
  in needs them. They are not the passwords of the firewall users.
- In a cluster both members answer. After a failover the policies know a device
  again when its access point next asks.

## SSH bastion

One place to sign in with SSH and go on to the servers inside. People use their
own user of the firewall: a password with the second factor, or a public key.
They never see the password or key of a server. It is off until you turn it on,
runs as a process without rights on the machine, and only administrators change
it.

```
fw# set bastion enabled from inside
fw# set user ann ssh-key laptop key "ssh-ed25519 AAAA..."
fw# set ssh-server nas address 192.168.1.10 login root user ann record
fw# commit
fw# exit
fw> show bastion
```

`show bastion` prints the key of the bastion. Add it to `authorized_keys` of the
account on the server, or set a password for the server instead. Then:

| Command | What it does |
| --- | --- |
| `ssh -p 2222 ann@fw` | Choose from a list of servers |
| `ssh -p 2222 ann+nas@fw` | Go to one server. Commands, `scp` and `sftp` work too |
| `ssh -J ann@fw:2222 root@nas` | Pass through with your own account on the server, if it has `tunnel` |

- With `record`, what appears on the screen is kept as an asciicast for 90 days
  unless you change it. What people type is not kept, except for a command
  without a screen, of which the first 1 MB in and out is kept. Files that
  `sftp` and new versions of `scp` copy are not. Tell the people who use it.
- The bastion remembers the key a server shows at the first connection and
  refuses another one. After you install a server again, use
  `clear ssh-host-key nas`. To be safe from the start, set `host-key`.
- Losing access ends open sessions within seconds, and so does
  `clear ssh-session`.
- Users of LDAP and RADIUS can sign in with their password. Google and SAML
  users need a user with an SSH key here.
- The firewall itself connects to the servers, so policies between zones do not
  apply to that part. The users of each server decide.

## DNS filtering

Blocks the names of advertising, malware and other sites for every device that
asks the firewall, so for all zones with `dns` access. It is off until you turn
it on, and uses nothing until then.

```
fw# set dns-filter enabled
fw# set dns-filter category malware for everyone
fw# set dns-filter list mine url https://example.com/names.txt
fw# set dns-filter group kids network 192.168.1.32/28 category adult
fw# commit
fw# exit
fw> show dns-filter
```

- It is [Nexora](https://github.com/azrtydxb/nexora) in a container. Its screens
  are on the DNS filtering page, with the questions of each device. They need no
  sign-in of their own.
- A change in those screens works at once and is saved in the configuration as
  its own version. A draft that somebody works on keeps its other changes. The
  screens wait while a commit is not confirmed. What a central server manages
  goes back at once when somebody changes it there.
- While the filter does not answer, devices get answers without it within a few
  seconds. The filter does not need Kubernetes to go on.
- Local names, forwarders and encrypted DNS work the same with and without it.
- `set dns-filter intercept` also catches devices that ask another DNS server.
  It cannot catch encrypted DNS, such as in some browsers.
- Some lists are only free for non-commercial use. Categories that use them need
  `set dns-filter accept-terms`.
- It keeps the last 50,000 questions in memory, not on disk.

## Kubernetes

The [operator](operator/README.md) runs in your own cluster and fills dynamic
address objects with its nodes, pods, services, ingresses and gateways, so rules
can use them.

## How it works

| Part | Where |
| --- | --- |
| API specification, the source of the server, client and command line syntax | `api/openapi.yaml` |
| Control service: draft, checks, commit, rollback | `cmd/ngfwd`, `internal/engine` |
| nftables rules and service configuration | `internal/render`, `internal/system` |
| RADIUS server for Wi-Fi accounts: settings, and who joined | `internal/render/radius.go`, `internal/radius` |
| SSH bastion, and its side in the control service | `cmd/ngfw-bastion`, `internal/bastion` |
| Guest Wi-Fi: the page, vouchers and who is signed in | `internal/guests` |
| Modules and containers | `internal/platform`, `cmd/ngfw-cni`, `packaging/modules` |
| App catalogue | `internal/catalog`, `test/apps` |
| SD-WAN: measuring lines and choosing between them | `internal/sdwan` |
| Acceleration of connections between sites | `internal/accelerate`, `cmd/ngfw-accelerate` |
| Signatures of intrusion prevention | `internal/ips` |
| DNS filter: its settings, screens and health | `internal/dnsfilter` |
| Decryption for inspection | `internal/decrypt`, `cmd/ngfw-decrypt` |
| Ready-made threat lists, early drop and what was blocked | `internal/feeds`, `internal/threats` |
| Apps and how to recognize them | `internal/apps`, `internal/classify`, `cmd/ngfw-apps` |
| Log of decisions and alerts | `internal/traffic` |
| Command line | `cmd/ngfw`, `internal/cli` |
| Updates, and which system starts | `internal/update`, `cmd/ngfw-update` |
| Web interface | `web` |
| Kubernetes operator | `operator` |
| Debian package and ISO | `packaging`, `iso` |

A change goes into a draft. Committing checks it, applies it as a whole and
keeps it as a numbered version. A commit can go back by itself unless it is
confirmed in time.

The configuration of a firewall is a text file, `/etc/ngfw/ngfw.conf`, in the
form that `show configuration` prints. Copy it off to keep it safe. To use a
copied or edited file, put it there and run `systemctl restart ngfwd`, or type
`load <file>` in configuration mode to look at the difference first. A file with
a mistake is set aside and the last good configuration stays in force. Passwords
in it are encrypted with `/var/lib/ngfw/secret.key`, which stays on the firewall.

## VPN

### Phones and laptops

**Add phone** on the VPN page shows a QR code for the WireGuard app, and so does
the command line. The device can connect at once, without a commit. A draft that
somebody works on stays as it is.

```
fw> phone anna-phone user anna
fw> phone visitor days 3 reach internet
```

- The first phone makes what is missing: the tunnel `phones` with a zone of the
  same name, and a copy of each policy for your own devices, so a phone may do
  the same as at home, with the same inspection. Policies for certain addresses
  are not copied. The copies are ordinary policies: later changes of the
  originals do not reach them. The web interface and SSH of the firewall stay
  closed to phones until you give the zone access.
- A guest gets an end, and with `reach internet` a tunnel of its own,
  `vpn-guests`, that leads only to the internet. To let a guest stay longer,
  change `expires` of the device.
- Phones connect to the first dynamic DNS name, or else to the public address of
  the firewall. If your provider shares one address between customers they cannot
  reach it. Use Tailscale then.
- The settings with the private key are shown only once and not kept. For a lost
  phone, delete the device and commit.

### Tunnels

A tunnel is an interface. Put it in a zone, and policies decide what may pass.

| | WireGuard | IPsec (IKEv2) |
| --- | --- | --- |
| Another firewall | a peer with its public key and networks | role `site`, with a shared secret |
| People | a peer per device, with a file for the WireGuard app | role `users`, with the VPN client built into their system |

```
fw# set interface vpn0 type wireguard mode static address 10.8.0.1/24
fw# set interface vpn0 wireguard listen-port 51820 public-address vpn.example.com
fw# set zone vpn interface vpn0
fw# set policy vpn-inside from vpn to inside action allow
fw# vpn-client vpn0 anna-phone user anna
fw# commit
```

- The firewall makes its own keys. `show vpn` lists the tunnels and its public
  keys. What `vpn-client` prints for a device is shown only once.
- A device can belong to a user. Policies can then name that user, and a
  disabled user cannot connect. The VPN password of an IPsec device is its own,
  not the one of the user.
- A user, a WireGuard peer and an IPsec client can have an end, such as
  `set user anna expires 2027-01-31T18:00:00Z`. Within seconds after it they are
  refused everywhere, as if turned off. They stay in the configuration, so a
  later end lets them in again.
- IPsec devices must trust the certificate of the firewall:
  `show vpn-certificate`, or the button on the VPN page. Windows only offers old
  algorithms by itself. Set strong ones with `Set-VpnConnectionIPsecConfiguration`.
- `set interface ts0 type tailscale mode none` joins a Tailscale network, or one
  with a coordination server of your own such as Headscale. Without an auth key,
  `show vpn` and the VPN page show where to sign in. Its traffic passes the
  policies of the firewall as well as the rules of that network. It is slower
  than the other two, because it does not run in the kernel.
- `set interface cf0 type cloudflared` with a token publishes services through a
  Cloudflare Tunnel. The program is treated like a machine of its own: its zone
  needs access to DNS, a policy to the internet, and one to each service.
- Networks behind a peer or site get a route by themselves, except 0.0.0.0/0. For
  a peer with that network, add static routes into the tunnel for what is there,
  or set `any-source` on it. Other senders count as forged.

## Apps

A policy can name apps, on any port, and whole categories of them:

```
fw# set policy no-streaming from guests to outside app [ video tiktok ] action reject
fw# set app erp domain erp.example.com
fw# set policy work from inside to outside app [ erp teams ] action allow
fw# commit
fw> show apps video
```

The app shows in the first data of a connection: the server name that TLS, QUIC
and HTTP ask for, or how protocols such as SSH, BitTorrent or WireGuard start.
Until then the connection waits. The packet that tells the app is held until the
policies have decided, so it never leaves when the app is forbidden. After that
the connection takes the fast path like any other.

- `web` stands for websites that no app in the list matches, `unknown` for
  connections that nothing recognizes, such as encrypted BitTorrent.
- `set system identify-apps` finds the app of every connection for the log.
- When the classifier, `ngfw-apps`, does not run, connections count as `unknown`:
  policies that need an app do not match, the others go on.
- A browser that encrypts the server name (ECH) shows only the name of its
  provider, such as Cloudflare. Apps that make calls directly between two people
  count as `stun`.

The list is in `internal/apps`. The domains come from
[domain-list-community](https://github.com/v2fly/domain-list-community) (MIT). To
bring them up to date, run `internal/apps/update.sh`.

## Threat blocking

Drops traffic from and to addresses on lists of attackers and criminals, before
any policy looks at it. It is off until you choose lists:

```
fw# set address drop type feed catalog spamhaus-drop
fw# set address attackers type feed catalog dshield
fw# set threat-blocking enabled zone outside list drop list attackers
fw# commit
fw> show threats
fw> show log threat
```

- `show threat-feeds` describes the ready-made lists, who makes them and their
  terms. The firewall downloads them from their makers, not more often than they
  allow. Any other list with one address per line works too, with `url` instead of
  `catalog`, and so do dynamic objects.
- A list is an address object, so policies can use it as well. `tor-exits` is
  meant for that: it is not dangerous as such.
- Senders are judged in the zones you name, where the internet comes in.
  Elsewhere the destination counts. A device inside that tries to reach a listed
  address shows up in `show threats` and raises an alert, because it may be
  infected.
- Private addresses are never blocked here, whatever a list says. Use
  `exception` for other addresses to leave alone.
- When a list gains an address, connections with it end.
- The driver of the network card drops listed senders before the kernel spends
  time on them (XDP), if the driver can and everything on that port is in the
  zones you named. Otherwise the firewall rules do it. `show threats` tells
  which. A card may lose its link for a moment when this starts.
  `set threat-blocking early-drop off` avoids the driver.
- Each sender and each pair of device and destination is logged once a minute at
  most. The counts have every packet.

## Intrusion prevention, modules and containers

Each policy that allows traffic can also look for attacks in it. `detect` raises
an alert, `block` also stops the connection:

```
fw# set ips enabled
fw# set policy guest-web ips block
fw# commit
fw> show ips
fw> show log follow
```

The engine looks at a connection until one side has sent 1 MB. After that the
connection takes the fast path, so large transfers run at full speed. An attack
that comes later in the same connection is not found.

Until then the engine itself sets the speed. With all 54,000 free signatures it
inspected 4.6 Gbit/s on one connection and 9.7 on eight, measured in a virtual
machine with 4 processors that also made the traffic. That is on amd64, where the
engine uses Hyperscan. Without it the same machine reached 0.7 and 1.7 Gbit/s.

`set ips on-failure deny` stops the traffic of blocking policies while the engine
starts or is down. Without it, that traffic passes without inspection.

The engine, Suricata 8, is a module. Modules run in containers on K3s, a small
Kubernetes, and only while the configuration needs them. Kubernetes writes no
firewall rules, routes or addresses. The firewall starts and forwards without it.

When idle, K3s takes about 550 MB of memory and 4 % of one processor, measured on
an amd64 virtual machine installed from the ISO. Of the memory, 260 MB always stays
in use. The rest is mostly its program file, which Linux drops when something else
needs the room. Intrusion prevention adds 450 to 700 MB. On a board with 2 GB of
memory or less, leave modules and containers off: nothing of this runs then.

Your own programs can run there too. Each is a device with its own address on a
bridge, and the zone of the bridge decides what it may do:

```
fw# set interface apps type bridge mode static address 192.168.50.1/24
fw# set zone apps interface apps
fw# set container web image docker.io/library/nginx:1.29 interface apps address 192.168.50.10
```

With an IPv6 network on the bridge, a container has IPv6 too. `host-part ::10` fixes
the end of its address. An address object of the type `interface` with the same
`host-part` stands for it in policies, also after the provider changed the prefix.

### App catalogue

Ready-made apps need no image name or settings to look up: UniFi Network, Omada
Controller, Home Assistant, Uptime Kuma, Grafana, ntfy, Vaultwarden and LibreSpeed.

```
fw> show app-catalog
fw> show app-catalog unifi
fw# app install unifi from inside accept-terms
fw# commit
fw> show containers
```

- Installing adds ordinary containers, objects and policies to the draft, so you can see
  and change all of it before the commit. Without `interface`, the app gets a network and
  zone called `apps`, which may use the internet. `from` names zones that may open the app.
- The firewall names the exact image, and downloads it from Docker Hub at the commit. It is
  not part of NG Firewall and has its own license. UniFi, Omada and the MongoDB they use
  are not open source, so `accept-terms` says that you agree to their terms.
- New versions of apps come with new versions of the firewall and wait for `app update`. Going
  back to an earlier configuration brings the earlier image back, but not earlier data. Make a
  backup in the app before you update it.
- `app remove` keeps the data. `show container-data` lists it, and `clear container-data`
  deletes it.
- An app has no more rights than your own containers: no USB, no Bluetooth, no Wi-Fi.
- UniFi and Omada need a processor with AVX, or ARMv8.2 such as in a Raspberry Pi 5.

`internal/catalog/apps.yaml` describes the apps, and says what to check before adding one.

Each module is a Debian package with its image inside, so it can be updated or
taken back on its own. The packages come from `packaging/build-modules.sh`.

### Encrypted connections

Most traffic is encrypted, so inspection sees little of it. A policy can open its
connections first:

```
fw# set decryption enabled
fw# set policy inside-to-internet ips block
fw# set policy inside-to-internet decrypt
fw# commit
fw> show decryption
```

Every device whose traffic is decrypted has to trust the certificate that the
firewall makes. `https://<firewall>/certificate` explains that for each kind of
device and needs no sign-in. The key never leaves the firewall and is not part of
the configuration, so a new installation has a new certificate.

- `set decryption except-host example.com` and `except-address <object>` leave
  sites and devices alone. So are services known to refuse decryption and sites
  with an extended validation certificate, unless `decrypt-all` is set.
- An app that refuses the certificate fails once, and is then left alone for a day.
  `set decryption on-failure deny` stops such connections instead.
- A site whose own certificate is not in order gives the same warning as before.
- QUIC is refused on policies that decrypt, so browsers use TCP.
- A policy can name apps and decrypt, for example only social media. Where the app
  decides, connections to the encrypted ports go through the proxy, which reads the
  app from their first data and follows the policy for it.
- The log names the server and says whether a connection was decrypted, and why not.

Port forwards are never decrypted, and zones with interfaces in a VRF cannot be yet.
Policy routes apply to decrypted connections too. Servers see the address of the firewall for
decrypted connections, and source NAT rules with a `from` zone do not apply to them. A
connection to an exception is recognised by the name that the client asks for,
which a malicious program can make up.

## Web application firewall

Services published through the reverse proxy can be protected against attacks in the
requests themselves, such as SQL injection, scripts, reading files and known holes like
Log4Shell. It needs no policy and no module, and works for `https` and `http` services:

```
fw# set published-service shop protection mode detect
fw# commit
fw> show log web
fw> show web-firewall
```

Start with `detect`, which only writes to the log what it would stop. Add an exception
for each normal request that shows up, then change to `block`:

```
fw# set published-service shop protection exception editor field content path /admin
fw# set published-service shop protection mode block
```

- The page Web firewall lists what was found, with a button that fills in the exception.
  An exception can name a `rule`, a `field` and a `path`. The more it names, the smaller it is.
- `protection app nextcloud` and `app wordpress` leave alone what is normal for them.
- `protection level 2` to `4` finds more, and also stops more normal requests.
- A visitor whose request is stopped sees a reference. Search the log for it.
- The log has the name of a parameter, cookie or header, never its value, because that can be a
  password. The same finding from the same address is logged once in ten seconds.
- While the inspection starts or is down, requests pass. `set web-firewall on-failure deny`
  refuses them instead.

It reads the first megabyte of a body. A longer form or document is refused (rule 10001), and of
a longer upload only the beginning is inspected. Pictures, video and `application/octet-stream` are not read,
and neither are the answers of your servers or what goes through a WebSocket. It makes known attacks harder. It
does not replace updates of the application.

The inspection is [OWASP Coraza](https://coraza.io) with the
[OWASP Core Rule Set](https://coreruleset.org), both under the Apache License 2.0. New rules
come with updates of the firewall. While no service uses it, nothing of it runs. In our tests it took about
45 MB of memory, 4 MB more for each further service, and 1 millisecond of a processor for a normal request.

## Telemetry

The firewall can tell your monitoring tools what it does. Each of these is off
until you set it:

```
fw# set telemetry log-server siem host logs.example.com protocol tls
fw# set telemetry flow-collector ntop host 192.168.1.20 port 2055
fw# set telemetry open-telemetry enabled url https://collector.example.com:4318
fw# set telemetry snmp enabled zone inside user librenms password a-long-password
fw# commit
fw> show telemetry
```

- **Log servers** get syslog (RFC 5424) with fields such as
  `policy=guest-web action=deny source=192.168.20.10`, and `app` when the app is
  known. The kinds are `policy`
  for policies that log, `ips`, `threat`, `web`, `system`, `audit` and `connection`, an entry with
  the traffic of each connection when it ends. The last is only sent when asked for.
- **Flow collectors** get IPFIX over UDP, with the interfaces, the bytes on the
  fast path and the addresses before and after NAT. A connection that goes on is
  reported every minute.
- **OpenTelemetry** gets measurements and, with `log`, log entries as OTLP over
  HTTP in JSON.
- **SNMP** is read-only. Version 3 users need SHA-256 and AES-128. A `community`
  turns on version 2c, which does not encrypt.
- **Prometheus** can read `https://<firewall>/api/v1/metrics` with an API token of
  the role `metrics`: `token add <user> prometheus metrics`.

A destination that is away never slows the firewall down. Entries wait in memory,
up to a limit, and `show telemetry` counts what was lost.

## Updates

An update is one signed file with our packages, the kernel and everything else of
Debian that a firewall has. Upload it on the page Updates, or let the firewall find
the latest release. It looks once a day and installs nothing without you:

```
fw> update check
fw> update install                    # what was found online
fw> update install /root/new.update   # or a file, which needs no internet
fw> show updates
fw> update start 0.2.0                # restart into it
```

The disk has two partitions for the system, A and B. One runs, and the new version
is installed in a copy on the other, so the running one is not touched and traffic
goes on. After the restart, the new version is on trial. It
stays once everything that worked before works again: the control service, the web
interface, the configuration, interfaces with their addresses, services and
modules. Otherwise the firewall restarts again after at most 10 minutes, and the
old version is back with its configuration. A new version that hangs is restarted
by a watchdog after 15 minutes. If it hangs before Linux itself runs, switch the
machine off and on, and the old version starts.

The version before stays on the disk. Go back to it with `update start`, or choose
it in the boot menu. It uses the configuration of today, or the one it had last if
it cannot read that. Logs, recordings and the data of containers are shared by all
versions. The root password and other changes made by hand in `/etc` belong to one
version.

A slow machine can get more time: write the seconds for a trial to
`/etc/ngfw/trial-seconds`. Kernel arguments go in `/etc/ngfw/cmdline`, followed by
`/usr/lib/ngfw/ngfw-update entry`.

Pushing a tag such as `0.2.0` publishes a release, once all tests passed. Releases
and builds from `main` are signed with the repository secret `UPDATE_KEY`, made with
`ngfw-update key`. A firewall accepts the key of the build it was installed from, so
losing that key means installing from an ISO again. Other builds use a key that
nobody keeps.

## Hardening

The installer puts only what the firewall uses on the disk, and takes away tools that
Debian adds, such as cron and its own network setup. In addition:

- `/usr` and `/boot` are read-only. Programs and the kernel only change with an update,
  in the system that does not run. Directories with logs, settings and data cannot hold
  programs that start.
- The kernel is locked: it loads only modules signed by Debian, and not even root can
  change it while it runs. Protocols and file systems that nobody uses here do not load.
- No program gives its user more rights, except two small ones that services need.
- Services run with as few rights as they can, in limits of systemd and AppArmor.
- SSH takes only modern encryption and passes nothing on, and users of the firewall get
  its command line instead of a shell.
- Entries of the boot menu cannot be changed at the console. If the firewall does not
  start at all, start the ISO and choose "Rescue an installed system". Whoever can do
  that at the machine can change it, because the disk is not encrypted.

`packaging/files/harden` does this at the installation and again in every update. To
change a program by hand all the same, use `mount -o remount,rw,bind /usr`. The next
update does not keep such changes if a package brings the file again.

## Development

Read [CONTRIBUTING.md](CONTRIBUTING.md) before adding a feature.

Needs Go, Node.js 22 and, for the traffic tests, root on Linux with nftables,
dnsmasq, unbound, tayga, wireguard-tools, strongSwan, igmpproxy, tcpdump, openssl, systemd-networkd, iperf3, conntrack, snmpd, snmpget, nfdump,
dhclient, dig, ping, pppd, pppoe-server, ssh, sshd and sshpass.

```
make web test       # build the web interface, run the unit tests
sudo make e2e       # check real traffic between network namespaces
make deb ARCH=arm64 # build the package
```

`iso/build.sh` runs in Debian 13 on the target architecture. See
[the workflow](.github/workflows/build.yml).

## License

[Apache 2.0](LICENSE)
