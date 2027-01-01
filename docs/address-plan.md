# IPAM

IPAM means IP address management. Plan your networks and addresses once and use their names everywhere:

=== "Web interface"

    1. **Network › IPAM**: **Add subnet** for the whole network and for each part of it.
    2. **Get addresses** finds free ones in a subnet: for a device, a DHCP range or a new subnet. **Add address** takes one you type.
    3. Use the names elsewhere, such as in the address of an interface.

    Networks that your interfaces have already are listed there too. **Add** puts one in the plan under the name of its zone, and changes nothing else.

    ![IPAM](images/gui/address-plan/address-plan.png)

    ![Get addresses or a network that nobody uses](images/gui/address-plan/address-plan!get-addresses.png)

    ![An interface with an address from the plan](images/gui/address-plan/interfaces=eth2.png)

=== "Command line"

    ```
    fw# set subnet company prefix 10.0.0.0/8
    fw# set subnet lan prefix 10.1.1.0/24
    fw# set allocation lan-dhcp subnet lan address 10.1.1.100-10.1.1.199 use dhcp
    fw# set allocation nas subnet lan address 10.1.1.10 mac 00:11:22:33:44:55
    fw# set interface eth2 mode static address lan
    fw# set dhcp eth2
    fw# set policy nas-offline from inside to outside source nas action deny
    fw# free-address lan
    fw# run show address-plan
    ```

**Forms know your networks**, planned or not. Choose an interface, and only the digits that can change are left to
type. The list below the input offers free addresses, planned ones and devices that the firewall has seen.
Type or paste a whole address or a name to use another one.

**Addresses in use.** Before the firewall offers an IPv4 address it asks the network whether a device has it, and it warns
when one has the address that you type. That takes about a second, and also finds devices that another router gave
their address. Apps are not installed on an address in use. In a network where another
router gives the firewall its address, choose one that this router gives to nobody else. Devices that are switched off or asleep can't answer,
IPv6 addresses are not checked, and the command line only checks in `free-address`.

![The DHCP server of an interface](images/gui/address-plan/dhcp=eth1.png)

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
  devices on the network, which it asks. It changes nothing: the web interface puts the
  result in the draft, on the command line you do that. Phone VPN chooses a network that is
  not planned.
- **[Containers and apps](containers.md)** with the address `auto` take a free one of their subnet, and it is
  noted here under their name. Apps from the catalogue do that by themselves.

**With several firewalls**, the plan of the central server goes to all of them by
itself and overrides theirs. Say who uses each part:

=== "Web interface"

    **Add subnet**, and choose the firewall under **Used by these firewalls**.

    ![A subnet for one firewall](images/gui/address-plan/address-plan+site-dubai.png)

=== "Command line"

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
