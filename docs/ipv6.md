# IPv6 and IPv4 together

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
