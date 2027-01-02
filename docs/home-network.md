# Set up internet and networks

From a fresh installation to a firewall that serves your networks, in an office, a homelab or at
home. Each part stands alone, so skip what you do not need. [Where to start](index.md#where-to-start)
has what comes after this.

The examples use `eth0` for the internet port and `eth1` for the inside. Yours have other names,
which the page Interfaces and `show interfaces` list.

Each step shows both ways: the web interface, and the command line, where you start with `configure`.
Nothing changes until you commit, and a commit goes back by itself after 5 minutes unless you confirm it.
See [Changing the configuration](configuration.md).

!!! tip "The pictures"
    They show only the fields that are filled in. Leave the others in the form as they are.

## Internet with PPPoE

=== "Web interface"

    1. **Network › Interfaces**: edit the internet port `eth0`. Set **IPv4 address** to **None** and **IPv6 address** to **Off**.
    2. **Add interface** with the type **PPPoE** and the login of your provider. It is on `eth0`,
       or on the VLAN of the provider, as in the picture.
    3. Edit `eth1` and choose `dsl` as **Track interface (prefix delegation)**, below **Part of the provider's prefix**.
    4. **Policies and objects › Zones**: edit `outside` and replace `eth0` with `dsl`.

    ![The new PPPoE interface](images/gui/home-network/interfaces+dsl.png)

=== "Command line"

    ```
    fw# set interface eth0 mode none
    fw# delete interface eth0 request-prefix
    fw# set interface dsl type pppoe parent eth0 username "name@provider" password "secret" request-prefix 56
    fw# delete zone outside interface eth0
    fw# set zone outside interface dsl
    fw# set interface eth1 prefix-from dsl
    ```

- **The provider uses a VLAN**, as many fiber lines do: make the VLAN first, on the
  internet port and without an address. Then use it for PPPoE in place of the port.

    === "Web interface"

        **Network › Interfaces**: **Add interface** with the type **VLAN** on the internet port, with **None** as the address.
        Then edit the PPPoE interface and choose the VLAN under **Parent interface**.

        ![The VLAN of the provider](images/gui/home-network/interfaces+wan35.png)

    === "Command line"

        ```
        fw# set interface wan35 type vlan parent eth0 vlan-id 35 mode none
        fw# set interface dsl parent wan35
        ```

- `request-prefix` asks for IPv6 for your networks. 56 is usual, some providers give 48 or 64.
  Leave it out, and `prefix-from` too, when the provider has no IPv6.
- The firewall lowers the size of packets by itself, as PPPoE needs. Many providers also take full
  packets of 1500 bytes over PPPoE (RFC 4638, baby jumbo frames): set `mtu 1500` on the PPPoE interface. The ports below it
  get 1508 by themselves. A provider that does not support it gets 1492.
- `show interfaces` and the dashboard **Network** tell whether the line is up and which address it got, and if not,
  why: the provider refuses the password, nothing answers, or the cable has no link.

## Internet with a fixed address

=== "Web interface"

    1. **Network › Interfaces**: edit `eth0`. Set **IPv4 address** to **Static** and enter the address. **IPv6 address** is a
       choice of its own: **Off** without IPv6, or what your provider offers.
    2. Without IPv6, edit `eth1` and set **IPv6 address** to **Link-local only**.
    3. **Network › Static routes**: choose **Add static route** to `0.0.0.0/0` with the gateway of the provider.

    ![The internet port with a fixed address](images/gui/home-network/interfaces=eth0.png)

    ![The route to the internet](images/gui/home-network/routes+0.0.0.0_0.png)

=== "Command line"

    ```
    fw# set interface eth0 mode static address 198.51.100.10/24
    fw# delete interface eth0 request-prefix
    fw# delete interface eth1 prefix-from
    fw# set route 0.0.0.0/0 gateway 198.51.100.1
    ```

With DHCP, such as from a cable provider, there is nothing to do.

## Change the inside network

Do this in one commit:

=== "Web interface"

    1. **Network › Interfaces**: edit `eth1` and replace the address.
    2. **Network › DHCP**: edit `eth1` and change the first and last address to the new network.
    3. **Review and commit**.

    ![The new range for DHCP](images/gui/home-network/dhcp=eth1--range.png)

=== "Command line"

    ```
    fw# delete interface eth1 address 192.168.1.1/24
    fw# set interface eth1 address 10.0.10.1/24
    fw# set dhcp eth1 start 10.0.10.100 end 10.0.10.249
    fw# commit
    ```

Your computer loses the connection, because its address is from the old network. Unplug the cable
for a few seconds so it asks for a new one, connect to the new address and type `confirm`. If that
takes longer than 5 minutes the old network comes back. `commit confirmed 15` gives you more time.

## VLANs

One VLAN for each group of devices keeps them apart. The switch and the access points must use the
same numbers. This makes one for guests that reaches only the internet:

=== "Web interface"

    1. **Network › Interfaces**: **Add interface** with the type **VLAN**.
    2. **Policies and objects › Zones**: **Add zone** with this interface. It may use `dns` and `ping` of the firewall.
    3. **Network › DHCP**: **Add DHCP server** for the interface.
    4. **Policies and objects › Policies**: **Add policy** from the new zone to `outside`.

    ![The VLAN for guests](images/gui/home-network/interfaces+guest.png)

    ![The zone for guests](images/gui/home-network/zones+guest.png)

    ![The addresses for guests](images/gui/home-network/dhcp+guest.png)

    ![The policy that lets guests reach the internet](images/gui/home-network/policies+guest-to-internet.png)

=== "Command line"

    ```
    fw# set interface guest type vlan parent eth1 vlan-id 20 mode static address 192.168.20.1/24
    fw# set interface guest prefix-from dsl
    fw# set zone guest interface guest access dns access ping
    fw# set dhcp guest start 192.168.20.100 end 192.168.20.249
    fw# set policy guest-to-internet from guest to outside action allow
    ```

For devices such as cameras and televisions, make another one the same way, and let the inside
reach them:

=== "Web interface"

    Do the same with VLAN 30 and a zone `things` that may use `dns` and `ntp`. Then add two policies: one to the
    internet, and one from `inside` to `things`.

    ![The policies for guests and things](images/gui/home-network/policies.png)

=== "Command line"

    ```
    fw# set interface things type vlan parent eth1 vlan-id 30 mode static address 192.168.30.1/24
    fw# set zone things interface things access dns access ntp
    fw# set dhcp things start 192.168.30.100 end 192.168.30.249
    fw# set policy things-to-internet from things to outside service web action allow
    fw# set policy inside-to-things from inside to things action allow
    ```

Zones without a policy between them do not reach each other. A guest page with terms or vouchers is
[described here](guest-wifi.md).

## Several ports as one network

A bridge makes a small switch of the ports. Policies apply to what enters or leaves the bridge, not
between its ports.

=== "Web interface"

    1. **Network › Interfaces**: edit `eth2` and `eth3` and set **Address** to **None**.
    2. **Add interface** with the type **Bridge** and both ports as **Members**.
    3. **Policies and objects › Zones**: **Add zone** with the bridge.

    ![A bridge of two ports](images/gui/home-network/interfaces+lab.png)

=== "Command line"

    ```
    fw# set interface eth2 mode none
    fw# set interface eth3 mode none
    fw# set interface lab type bridge mode static address 192.168.40.1/24 member eth2 member eth3
    fw# set zone lab interface lab access dns
    ```

### Spanning tree

Two cables between the bridge and the same switch, or a cable between two wall sockets, make a loop: one
broadcast then goes round without end and the network stops. The Rapid Spanning Tree Protocol (RSTP) finds
loops and keeps one port of each closed, until the other path fails.

=== "Web interface"

    1. **Network › Interfaces**: edit the bridge. **Spanning tree protocol** is **RSTP** for a new bridge. Bridges that
       are older than this setting have it off, so choose it there.
    2. Put ports with only end devices under **Edge ports** and **BPDU guard**.
    3. After the commit, **Spanning tree** on the same page shows the root bridge, and the role and state of each port.

    ![Root bridge, and role and state of each port](images/gui/home-network/interfaces~spanning-tree.png)

=== "Command line"

    ```
    fw# set interface lab spanning-tree protocol rstp
    fw# set interface lab spanning-tree edge-port eth3
    fw# set interface lab spanning-tree bpdu-guard eth3
    fw# commit
    fw# exit
    fw> show spanning-tree
    ```

- **Root bridge:** the firewall has `priority 61440`, the worst, so one of your switches becomes the root bridge. With
  `priority 0` the firewall does.
- **Edge ports** (PortFast) forward at once. Other ports wait 3 seconds for a BPDU first.
- **BPDU guard** shuts a port down for 5 minutes when a switch or another bridge is connected there, and sends the event
  `link-guard-down`. Containers and virtual machines on a bridge with a spanning tree always have it.
- **Root guard** (`root-guard`) is for a port to switches of others: they can never become the root bridge through it.
- **Switches with BPDU guard:** some switches shut down a port where a BPDU arrives. Turn that off at the switch for the ports to
  this firewall before you turn on a spanning tree here.
- **MSTP:** the switches see the firewall as a neighbor with RSTP outside of their region. The bridges here have one
  state for each port, not one for each VLAN, so MSTP itself would add nothing.
- **PVST+ and Rapid PVST+** (Cisco): the firewall takes part in the tree of VLAN 1 on a trunk, or of the VLAN of an access port. BPDUs for
  other VLANs pass the bridge, and a closed port is closed for all VLANs. `spanning-tree mode mst` on the switch avoids the difference.
  This was not tried with a Cisco switch.
- **A bridge of VLAN interfaces** sends its BPDUs inside the VLAN. Other firewalls of this kind understand that, most switches do not.
- **EVPN:** a VXLAN interface with `evpn` passes no BPDUs, so each site has a spanning tree of its own.
- **Speed:** the ports of a bridge with a spanning tree do not use the fast path, because it would not notice a change of the tree.

`type bond` joins ports to one faster or safer connection to a switch, with LACP or as a backup.

## Jumbo frames

Packets of 9000 bytes cost the devices less work for large transfers, such as those of a NAS. All devices in that
network and the switch need the same size. Everywhere else 1500 is right, because the internet does not carry more.

=== "Web interface"

    **Network › Interfaces**: edit the interface and set **MTU** to 9000. The field is on the tab **Hardware** of a port, and under **More settings** of other interfaces.

    ![Packets of 9000 bytes](images/gui/home-network/interfaces=eth1--tab-hardware.png)

=== "Command line"

    ```
    fw# set interface eth1 mtu 9000
    ```

- Set it only where the devices are. The firewall raises what carries the interface: the port of a VLAN and the members of
  a bridge or bond. Other VLANs on the same port stay at 1500.
- A commit refuses more than the network card can send. **System › Hardware › Network adapters** and `show hardware ports`
  show the size in force and the maximum of each card.
- Devices learn the size over DHCP (option 26) and IPv6 router advertisements, but many ignore it for IPv4. Containers
  get the size of their network when they start, and virtual machines need it set inside.
- Between a network with jumbo frames and one without, the firewall lowers the size for TCP and tells other senders.
- VPN and VXLAN keep a size that fits through the internet. Set a larger `mtu` by hand if the way between the sites carries it.
- Most network cards restart when the size changes, so the link can be away for a moment.

## Flow control

With Ethernet flow control (802.3x), a port that cannot keep up sends pause frames, and the other end stops sending. That avoids
loss, but one slow device can then hold up the whole link. New installations switch it off, because a full queue that
drops a packet costs less delay than a link that stands still. An earlier installation keeps what the driver does, which often is on.

=== "Web interface"

    **Network › Interfaces**: edit the port, open the tab **Hardware** and choose **Flow control (802.3x)**.

=== "Command line"

    ```
    fw# set interface eth1 flow-control off
    ```

`on`, `receive` and `send` are the other choices. Both ends negotiate it, so the switch has a say too: `show hardware ports`
shows what is in force. A change makes the port connect again, which takes a few seconds. Without a value, a port
keeps what it has until the next restart, and then what the driver does. Priority flow control (PFC, 802.1Qbb) for lossless
storage networks is not supported.

## XDP and other offloads

The tab **Hardware** of a port has all that concerns its network card: MTU, flow control, XDP, and a list of what the card
supports and what is in use. `show hardware ports` lists the offloads in use too.

With XDP, the driver of the card handles packets before the network stack. It runs on the processor, so it is not hardware
offload, but it is the earliest place to drop a packet. [Threat blocking](threat-blocking.md) uses it to drop listed
senders, on ports where everything is in its external zones. It is on by default where the driver has native XDP. Turn it off for a card that misbehaves:

=== "Web interface"

    **Network › Interfaces**: edit the port, open the tab **Hardware** and set **XDP** to **Off**.

    ![The hardware settings of a port](images/gui/home-network/interfaces=eth0--tab-hardware.png)

=== "Command line"

    ```
    fw# set interface eth0 xdp off
    ```

nftables then drops the listed senders. `native` is the default. The link can go down for a moment when XDP starts or stops.

A card with SR-IOV can also give containers [network adapters of their own](host-devices.md#network-adapters-with-sr-iov).

## Fixed addresses and names

=== "Web interface"

    1. **Network › DHCP**: edit the server and add the device under **Reservations**. The list **Leases** on the same page
       shows the hardware address of each device.
    2. **Network › DNS › DNS servers**: add the name under **Local DNS records**.

    ![A reservation for a NAS](images/gui/home-network/dhcp=eth1--reservation.png)

=== "Command line"

    ```
    fw# set dhcp eth1 reservation nas mac 00:11:22:33:44:55 address 192.168.1.10
    fw# set dns host nas address 192.168.1.10
    ```

Devices that got an address by DHCP and tell their name are known in DNS under that name already.
`show leases` lists them.

### DHCP options

Devices get this firewall as their default gateway and DNS server, and as their NTP server if their zone has `ntp`
access. All of it can be changed for a network, and for one device with a reservation:

=== "Web interface"

    1. **Network › DHCP**: edit the server. **Default gateway**, **DNS servers**, **NTP servers** and **Domain name** have
       inputs of their own. In each, `firewall` stands for this firewall.
    2. Under **DHCP options**, **Add** one and choose it by its name or number. The input then asks for what this option takes.
    3. For one device only, add the option below its entry under **Reservations**.

    ![Options for a network with telephones](images/gui/home-network/dhcp=eth1--options.png)

=== "Command line"

    ```
    fw# set dhcp eth1 gateway 192.168.1.1 ntp-server 192.168.1.9 domain lab.example.com
    fw# set dhcp eth1 dns-server firewall dns-server 192.168.1.53
    fw# set dhcp eth1 option tftp-server value http://prov.example.com/p/boot
    fw# set dhcp eth1 option unifi-controller address 192.168.1.10
    fw# set dhcp eth1 option 224 type text value building-2
    fw# set dhcp eth1 reservation camera mac 00:11:22:33:44:66 address 192.168.1.11
    fw# set dhcp eth1 reservation camera option dns-servers address 9.9.9.9
    ```

`show dhcp-options` lists the options that the firewall knows by name, with their numbers and an example. The usual ones:

| Name | Number | What for |
| --- | --- | --- |
| `tftp-server` | 66 | Where telephones find their settings. A name, an address, or a URL such as `http://prov.example.com/p/boot` |
| `tftp-servers` | 150 | The same as addresses, for telephones of Cisco |
| `boot-file` | 67 | File to start from. For computers, [network boot](#network-boot) is easier |
| `unifi-controller` | 43 | Address of the UniFi Network controller, for access points and switches in another network |
| `capwap-controllers` | 138 | Controllers of access points, such as Omada |
| `vendor-specific` | 43 | Anything else a maker wants here, as bytes such as `01:04:c0:a8:01:0a`, or as text |
| `static-routes` | 121 | Routes, such as `"10.20.0.0/16 via 192.168.1.2"`. The default gateway is added by itself |
| `domain-search` | 119 | Domains to try for short names |
| `timezone`, `posix-timezone` | 101, 100 | Time zone. `firewall` takes the one of this firewall |
| `time-offset` | 2 | Seconds from UTC, without daylight saving time |
| `wins-servers` | 44 | WINS servers for old Windows networks |
| `sip-servers` | 120 | SIP servers |
| `proxy-auto-config` | 252 | WPAD. The [proxy](proxy.md) of this firewall announces itself |
| `captive-portal` | 114 | The [captive portal](guest-wifi.md) of this firewall announces itself |

- Any other number from 1 to 254 works too. `type` says how to encode its value: `text`, `hex`, `addresses`, `uint8`, `uint16`,
  `uint32`, `int32` or `boolean`. Without it, the value decides by what it looks like.
- A known option that DHCPv6 has as well goes out there too when you use its name. `v6-` and a number is a DHCPv6 option by itself.
- `always` sends an option to devices that do not ask for it, which some telephones and access points need.
- An option without a value is not sent, even if the firewall would do so by itself.
- `gateway none` gives devices no way out of their network. With a gateway other than this firewall, what devices send to
  other networks does not pass the policies here.
- Devices take new options when they renew their address, at the latest after half the lease time.

### Network boot

Computers without a system can start from the network, with PXE or UEFI HTTP boot. Each gets the file for its firmware, and the
firewall can serve the files itself:

=== "Web interface"

    1. **Network › DHCP**, under **Boot files (TFTP)**: **Upload** the files, such as those of [iPXE](https://ipxe.org/).
    2. Edit the DHCP server, and under **More settings** enter the file for each kind of firmware. **Boot server (TFTP)** stays empty for this firewall.

    ![Files for each kind of firmware](images/gui/home-network/dhcp=eth1--boot.png)

=== "Command line"

    ```
    fw# set dhcp eth1 boot bios undionly.kpxe uefi ipxe.efi uefi-arm64 ipxe-arm64.efi
    fw# set dhcp eth1 boot ipxe http://192.168.1.10/menu.ipxe
    ```

    Files come from your own computer, with `kvguard -connect`:

    ```
    fw> boot-file add ipxe.efi
    fw> show boot-files
    ```

    `boot-file delete ipxe.efi` removes one.

- `ipxe` is for devices that run iPXE already. They get this script instead of iPXE once more.
- `server` names another TFTP server. `http-url` and `http-url-arm64` are for UEFI HTTP boot, with the full address of the file.
  The firewall serves files only with TFTP.
- The TFTP server only reads, and only answers networks whose DHCP server sends devices to it, also with
  `option tftp-server address firewall`. TFTP has no encryption and no sign-in: everybody in these networks can read the files, so keep
  passwords out of them.
- A file can have 256 MB, and all together 1 GB. In a [cluster](cluster.md), upload them to both firewalls.
- With Secure Boot, a computer only starts files that are signed for it.

### A DHCP server somewhere else

When a server in another network gives out the addresses, such as one of Windows, the firewall can pass the
requests on to it instead of answering them:

=== "Web interface"

    1. **Network › DHCP**: delete the server of that interface.
    2. Under **DHCP relay** on the same page, **Add DHCP relay** with the interface of the devices and the address of the server.

    ![Requests go to another server](images/gui/home-network/dhcp+guest--relay.png)

=== "Command line"

    ```
    fw# delete dhcp guest
    fw# set dhcp-relay guest server 192.168.1.10
    ```

The server needs a range for the network of these devices. An IPv6 address is taken as a DHCPv6 server.

## DNS

The firewall answers DNS for zones with `dns` access, and asks 9.9.9.9 and 1.1.1.1 unless you change
`dns forwarder`. To hide the questions from the provider, ask over TLS:

=== "Web interface"

    **Network › DNS › DNS servers**: the page shows on top how a name is looked up, for your network and for the firewall itself. Under
    **DNS servers**, add the servers under **Upstream servers (DoT/DoH)** and the domain under **Other servers for some
    domains**. Then **Save to draft**.

    ![How a name is looked up](images/gui/home-network/dns~resolution-path.png)
    ![The DNS servers](images/gui/home-network/dns~dns-servers.png)

=== "Command line"

    ```
    fw# set dns encrypted-forwarder dns.quad9.net address 9.9.9.9 address 149.112.112.112
    fw# set dns forward-domain corp.example server 10.20.0.53
    ```

With an encrypted forwarder nothing goes out unencrypted any more, except questions for the time
servers, because encryption needs the right time. `forward-domain` asks another server for one
domain, such as the one of a company behind a VPN. Blocking advertising and malware is
[DNS filtering](dns-filtering.md).

`dns host` answers names of your own, with an IPv6 address as well if you like. `*.` in front stands for
every name below a domain, for example when one reverse proxy serves them all:

=== "Web interface"

    **Network › DNS › DNS servers**, part **Local DNS records**.

    ![A name for everything below a domain](images/gui/home-network/dns~local-dns-records.png)

=== "Command line"

    ```
    fw# set dns host *.home.example.com address 192.168.1.20
    ```

### DNS while you change something

A commit does not interrupt DNS. New virtual machines, containers, reserved addresses and own names are taken over while
the DNS server runs. These changes restart it: own names with `*.`, the DNS servers and domains, DHCP ranges and
options, turning DNS filtering on or off, and which networks get DNS or DHCP. Questions, and requests for an address, then wait for a moment, usually less than half a
second, and are answered after that.

### DNS for the firewall itself

All of this is for the devices on your network. The firewall uses the same servers for its own work, such as
updates, lists and time servers, but never asks the DNS filter. It can also have servers of its own:

=== "Web interface"

    **Network › DNS › DNS servers**, under **System DNS servers**: add them under **Upstream servers**.

    ![DNS servers of the firewall itself](images/gui/home-network/dns~system-dns-servers.png)

=== "Command line"

    ```
    fw# set system dns-server 1.1.1.1 dns-server 9.9.9.9
    ```

- Local names, and domains with other servers, are found as before.
- These servers are asked without encryption. If none of them answers, the firewall asks like your network does.
- Address objects with names, and published services, always look names up like the devices do, so policies
  match the addresses that devices connect to.

## Port forwards

One policy opens a port and sends it to a device inside:

=== "Web interface"

    1. **Policies and objects › Services**: **Add service** with the protocol and port.
    2. **Policies and objects › Policies**: **Add policy** from `outside` with this service, add the part **Port forward** and enter the address of the device.

    ![The policy that forwards the port](images/gui/home-network/policies+game.png)

=== "Command line"

    ```
    fw# set address nas value 192.168.1.10
    fw# set service game protocol udp port 27015
    fw# set policy game from outside service game action allow send-to address nas
    ```

The port at the device can differ, with `send-to port`. The zone of the device can stay empty, because its address
tells it.

For websites, send the traffic to a [load balancer](published-services.md) instead: then the firewall takes care of the
certificate and can look for attacks.

## Calls and games on a busy line

The firewall can hold the line just below its real speed. That keeps delays short while somebody downloads:

=== "Web interface"

    **Policies and objects › Traffic shaping**, part **Bufferbloat control (SQM)**: **Add SQM interface**, choose the internet connection and enter both rates.

    ![The rates of the internet connection](images/gui/home-network/shaping+dsl.png)

=== "Command line"

    ```
    fw# set shaping dsl download-mbit 900 upload-mbit 450
    ```

Use 90 to 95 percent of what a speed test shows. Shaped traffic does not take the fast path, so a
line of 1 Gbit/s needs a processor that can keep up. Test the speed again afterwards. How it works is in
[Bufferbloat control (SQM)](bandwidth.md#bufferbloat-control-sqm). To limit
downloads or let calls go first, see [Bandwidth and priority](bandwidth.md).

## A name for your address

=== "Web interface"

    **Network › DNS › Dynamic DNS**: **Add dynamic DNS name**.

    ![A name at Cloudflare](images/gui/home-network/dynamic-dns+home.example.com.png)

=== "Command line"

    ```
    fw# set dynamic-dns home.example.com interface dsl provider cloudflare password "the API token"
    ```

The firewall knows about 90 services by name, and the dialog asks only for what the chosen one needs:

- **Services that give out names**, such as No-IP, Dynu, Duck DNS, Dyn, FreeDNS, dynv6, deSEC, ClouDNS, IPv64 and
  Hurricane Electric.
- **Companies that manage your domain**, such as Cloudflare, Amazon Route 53, Azure, Google Cloud, GoDaddy, Hetzner,
  IONOS, OVHcloud, Namecheap, Porkbun, Gandi, DigitalOcean, STRATO and TransIP. The firewall finds the domain by
  itself and adds the record if there is none.
- **Everything else**: `dyndns2` for another service with the DynDNS protocol, `rfc2136` for a DNS server of your
  own, and `url` for any web address.

```
fw> show dynamic-dns-services
fw> show dynamic-dns-services no-ip
fw> show dynamic-dns
```

The first two list the services and what one of them needs. The last tells how the last update went.

### With a DNS account

A [DNS account](certificates.md#dns-providers) that proves domains for certificates can also keep a name up to
date, so the token is stored once. Azure, Google Cloud, TransIP and the interface of netcup always need one.

=== "Web interface"

    In **Add dynamic DNS name**, choose the service and then the **DNS account**. Its menu can also add one.

    ![A name that uses a DNS account](images/gui/home-network/dynamic-dns+office.example.com.png)

=== "Command line"

    ```
    fw# set dns-account hetzner provider hetzner token "the API token"
    fw# set dynamic-dns office.example.com interface dsl provider hetzner account hetzner
    ```

### Good to know

- The firewall sends its own public address. Behind another router, where the interface has a private address, nothing
  is published.
- Services that only know IPv4 do not offer the IPv6 choice.
- An update is repeated after 25 days without a change, because some services delete names that are never updated.
- Services that always take the address that a request comes from, such as dy.fi, are not in the list, because the
  request can leave through another line.

## Printers, Chromecast and AirPlay in another network

=== "Web interface"

    **Network › mDNS and IGMP**, part **mDNS repeater**: choose the interfaces, then **Save to draft**.

    ![Device discovery between two networks](images/gui/home-network/discovery~mdns-repeater.png)

=== "Command line"

    ```
    fw# set mdns interface eth1 interface things
    ```

Devices then see each other across these networks. A policy must still allow the connections.

## Television of the provider

For IPTV that uses multicast, name where it comes in and where the receivers are, and allow it:

=== "Web interface"

    1. **Network › mDNS and IGMP**, part **IGMP proxy**: choose where it comes in and where the
       receivers are. **Save to draft**.
    2. **Policies and objects › Address objects**: add `multicast` with `224.0.0.0/4`.
    3. **Policies and objects › Policies**: add a policy from `outside` to `inside` with this destination.

    ![Television from the provider](images/gui/home-network/discovery~igmp-proxy.png)

=== "Command line"

    ```
    fw# set igmp-proxy upstream dsl downstream eth1
    fw# set address multicast value 224.0.0.0/4
    fw# set policy television from outside to inside destination multicast action allow
    ```

Many providers send it in a VLAN of its own. Then make that VLAN an interface in a zone of its own
and use it as `upstream`.

## Know when something breaks

=== "Web interface"

    **Alerts and automation › Notifications**: **Add notification channel**. **Send test** in the list tries it.

    ![An alert by mail](images/gui/home-network/notifications+me.png)

=== "Command line"

    ```
    fw# set alert me type email recipient me@example.com sender fw@example.com server smtp.example.com:587 username me password "app password"
    fw# commit
    fw# exit
    fw> test alert me
    ```

It can also be your phone, Slack, Teams or another service, and rules decide what you hear about. See
[Notifications](notifications.md).

## Replace the router you have

1. Set everything up while the firewall is behind the old router, and test it with one computer.
2. Make a [copy of the configuration](configuration.md#make-a-copy).
3. Note the login for PPPoE and the VLAN number of the provider. Often the old router shows them.
4. Move the internet cable to the firewall and commit the settings of the line. Some providers
   remember the old router: turn their modem off for a few minutes.
5. Check with `show interfaces`, a speed test, and a page such as test-ipv6.com.

To go back, connect the old router again. Nothing in it has changed.

## More settings

In the web interface these are in the same form, rarely used ones under **More settings**.

| Setting | Meaning |
| --- | --- |
| `lease-minutes` | DHCP: how long a device keeps its address |
| `bond-mode` | Interface of the type `bond`: `lacp` uses all ports and needs a switch with LACP (802.3ad). `active-backup` uses one port and works with any switch |
| `prefix-id` | Interface with `prefix-from`: which /64 of the delegated prefix it gets. Empty picks the VLAN ID, or a free one |
| `overhead` | Under `shaping`: bytes that the line adds to each packet. The default of 44 is safe for all common lines |
| `hostname` | Under `system`: the name of this firewall |

## What to turn on next

[Threat blocking](threat-blocking.md) and [DNS filtering](dns-filtering.md) take a minute each.
[Phones on the way](vpn.md) connect with a QR code. [Intrusion prevention](intrusion-prevention.md)
needs more memory and processor.
