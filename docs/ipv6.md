# IPv6 and IPv4 together

<!-- pictures: set interface eth0 mode none; delete interface eth0 request-prefix; set interface dsl type pppoe parent eth0 username name@provider password secret request-prefix 56; delete zone outside interface eth0; set zone outside interface dsl; delete interface eth1 prefix-from; set interface lan type vlan parent eth1 vlan-id 10 mode static address 192.168.10.1/24; set zone inside interface lan; set interface phones type vlan parent eth1 vlan-id 11 mode static address 192.168.11.1/24 prefix-from dsl; set zone inside interface phones -->

A new firewall asks the provider for an IPv6 prefix and gives a part of it to the
inside. IPv4 and IPv6 then work side by side, under the same policies.

=== "Web interface"

    1. **Network › Interfaces**: enter the length of the prefix at the internet connection. At each inside interface, set **IPv6 address**
       to **Part of the provider's prefix** and choose that connection.
    2. **Policies and objects › Address objects**: an object of the type **Interface** stands for a device whose network changes.
    3. **Policies and objects › Policies**: allow what outsiders may reach.
    4. **Policies and objects › Policies**, view **NAT**, part **NAT64 and DNS64**: for devices without IPv4.

    ![The inside takes its IPv6 network from the provider](images/gui/ipv6/interfaces=lan.png)

    ![One device, whatever its network is](images/gui/ipv6/addresses+nas.png)

    ![A DHCP server that gives fixed IPv6 addresses](images/gui/ipv6/dhcp+lan.png)

=== "Command line"

    ```
    fw# set interface dsl request-prefix 56
    fw# set interface lan prefix-from dsl
    fw# set address nas type interface interface lan host-part ::10
    fw# set policy publish-nas from outside to inside destination nas service web action allow
    fw# set dhcp lan start 192.168.10.100 end 192.168.10.199 ipv6 both reservation nas mac 00:11:22:33:44:55 address 192.168.10.10 host-part ::10
    fw# set nat64 enabled true zone outside ipv6-only-network phones
    fw# set interface four type dslite mode none tunnel remote aftr.example.net
    ```

## A way for IPv4 and a way for IPv6

Each interface has two settings, and every combination works, such as a fixed IPv4 address with
announced IPv6, or IPv6 alone:

```
fw# set interface eth0 mode static address 198.51.100.10/24 ipv6-mode slaac request-prefix 56
fw# set interface eth2 mode dhcp ipv6-mode static address 2001:db8:1::2/64
fw# set interface eth3 mode none ipv6-mode static address 2001:db8:2::1/64
```

`mode` is for IPv4: `static`, `dhcp` or `none`. With PPPoE, the provider gives the address and `mode` stays `none`.
`ipv6-mode` is for IPv6:

| `ipv6-mode` | In the web interface | What it does |
| --- | --- | --- |
| `auto` | Automatic, as the network offers | Takes addresses from router announcements and from DHCPv6 |
| `slaac` | Automatic, router announcements (SLAAC) | Takes no address from DHCPv6. It can still ask for a prefix |
| `dhcpv6` | Automatic, DHCPv6 | Takes only the address that a DHCPv6 server gives. The router comes from its announcements |
| `static` | Fixed | Uses the IPv6 addresses you enter. Add a route to `::/0` for the internet |
| `prefix` | Part of the provider's prefix | Takes a network from the interface in `prefix-from`, for the inside |
| `link-local` | Link-local only | Has only the address that works on the same cable |
| `off` | Off | Has no IPv6 at all |

A configuration from before this setting has no `ipv6-mode`. It works as it did: IPv6 then follows `mode`,
`request-prefix` and `prefix-from`. Editing the interface on the page Interfaces writes down what that was.

## Good to know

- **With PPPoE**, move `request-prefix` from the port to the PPPoE interface, and
  let the inside take its part from there. It also works next to a fixed IPv4
  address.
- **Address objects of the type `interface`** hold the networks of an interface,
  or with `host-part` one device in them. They follow within seconds when the
  provider changes the prefix. `dynamic-dns` can publish such a device.
- **Devices choose their own address** unless `ipv6` of the DHCP server is
  `assigned` or `both`. Android cannot use assigned addresses.
- **NAT** is not needed for IPv6. For a line without a prefix, `sender ipv6` in
  the [standard](policies.md#source-nat) to that zone shares the address of the firewall. A
  [network translation](policies.md#swap-whole-networks) swaps a whole network one to one. Policies also send
  ports to servers with IPv6.
- **NAT64 and DNS64** let devices without IPv4 reach IPv4 servers. Policies about
  IPv4 addresses, users and zones hold for them. Phones and computers that
  support it stop using IPv4 in an `ipv6-only-network`, others keep it. The
  translator is a normal program and slower than the fast path, does not follow
  the way out of policies or SD-WAN, and reaches only the internet, not IPv4 devices inside.
  With DNS filtering, all devices of such a network count as one.
- **Providers with only one of the two**: `dslite`, `map-e` and `map-t` carry IPv4
  over IPv6, `6rd` and `sit` (6in4) IPv6 over IPv4. The numbers for `map-e`,
  `map-t` and `6rd` come from the provider and are typed in. The firewall does
  not read them from the DHCP answers of the provider:

    === "Web interface"

        **Network › Interfaces**: **Add interface** and choose the type, such as **IPv4 over IPv6 (MAP-E)**.

        ![An interface for MAP-E](images/gui/ipv6/interfaces+four.png)

        ![An interface for 6rd](images/gui/ipv6/interfaces+six.png)

    === "Command line"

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
- **DHCPv6 in another network**: a [DHCP relay](home-network.md#a-dhcp-server-somewhere-else) takes IPv6 addresses of servers too.
  Prefixes for routers behind it are not passed on.
- **Television over IPv6**: `set igmp-proxy ipv6 true` passes on what receivers
  ask for.
- **VPN users** get IPv6 next to IPv4: phones from a private network of their own,
  under the address of the firewall on the internet, other WireGuard devices from
  the IPv6 address of the interface, and IPsec users from `address-pool-ipv6`.
  Phone tunnels made before this have IPv4 only.
- **Cloudflare Tunnel** reaches your services over IPv4. Visitors can use IPv6,
  because Cloudflare takes care of their side.

<!-- pictures: set interface lan prefix-from dsl -->

## Rules of the provider for MAP

`psid-offset` is the offset of the port numbers, 6 unless the provider says otherwise. `draft-address` builds the IPv6
address as in the draft of the standard, which some providers in Japan use.
