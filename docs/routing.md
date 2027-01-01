# Routing

<!-- pictures: set interface eth0 mode static address 198.51.100.10/24; delete interface eth0 request-prefix; delete interface eth1 prefix-from; set route 0.0.0.0/0 gateway 198.51.100.1; set interface eth2 mode static address 192.0.2.2/24; set zone inside interface eth2; set address cameras value 192.168.1.128/25; set address partners value 10.20.0.0/16 -->

=== "Web interface"

    - Another way for some traffic: **Policies and objects › Policies**, **Add policy** with the part **Policy routing**.
    - OSPF, BGP, IS-IS and RIP: **Network › Routing protocols**. Each has its settings, and a list of neighbors or interfaces.
    - Tunnels: **Network › Interfaces**, **Add interface** with the type of the tunnel.
    - VRFs: **Network › VRFs**, **Add VRF**.

    ![A policy that chooses the way out](images/gui/routing/policies+backup-line.png)

    ![BGP with one neighbor](images/gui/routing/routing~bgp.png)

    ![A BGP neighbor](images/gui/routing/routing+192.0.2.1.png)

    ![A GRE tunnel](images/gui/routing/interfaces+site2.png)

    ![A VRF](images/gui/routing/vrfs+lab.png)

=== "Command line"

    ```
    fw# set policy backup-line from inside source cameras action continue way-out gateway 198.51.100.1 strict
    fw# set routing ospf interface eth2 password a-password
    fw# set routing bgp as 65001 network 10.1.0.0/16 neighbor 192.0.2.1 as 65002 accept partners bfd
    fw# set interface site2 type gre mode static address 10.255.0.1/30 tunnel remote 203.0.113.9
    fw# set vrf lab interface eth3
    ```

- **Policies** send traffic another way with `way-out`, by zone, address objects, service, user or time.
  With `continue` the policy chooses only the way, and those below decide what may pass.
  The first match with a way out counts. `strict` drops the traffic while that way is
  down, `normal` makes an exception. A policy with `app` cannot choose the way, because the app shows too late. Answers to connections from outside leave
  where the connection came in.
- **BGP, OSPF, IS-IS, RIP and BFD** run in FRRouting, which starts only when one
  of them is configured. `show routing` lists the neighbors, `show routes` all
  routes in force. A neighbor needs no policy to reach the firewall.
- **Tunnels** (`gre`, `ipip`, `sit`, `vxlan`, `geneve`, `l2tp`) do not encrypt.
- **EVPN** connects many sites with one VXLAN interface. BGP finds the sites and
  tells where each device is, see below.
- **VRFs** are separate routing tables. An interface in a VRF cannot offer DHCP,
  DNS or time.

## Networks over several sites (EVPN)

<!-- pictures: delete vrf lab; set interface eth2 address 10.0.0.1/24 -->

=== "Web interface"

    1. **Network › Routing protocols**, part **BGP**: add each site as a neighbor with **Also exchange networks shared over sites (EVPN)**.
    2. **Network › Interfaces**: **Add interface** with the type **VXLAN tunnel** and **Connect many sites, which BGP finds (EVPN)**.
    3. Put it in a bridge with the port of the network, or in a VRF.

    ![A VXLAN interface with EVPN](images/gui/routing/interfaces+vx-office.png)

    ![The bridge that stretches the network](images/gui/routing/interfaces+office.png)

=== "Command line"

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
